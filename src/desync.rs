//! Воздействия на уровне пакетов: дурение, `ip_id` и разрезы TCP
//! (`multisplit`, `multidisorder`, `fakedsplit`, `hostfakesplit`) с
//! перекрытием номера последовательности.
//!
//! Всё сводится к одному копированию — [`rewrite`]: заголовки, приставка и новая
//! нагрузка пишутся в готовый буфер, длины и контрольные суммы пересчитываются.
//!
//! Поведение повторяет zapret2 (`winws2`) так, как оно записано в его Lua и
//! видно в захвате оригинала:
//!
//! * дурение ([`fooling`]) — сдвиги номера последовательности, подтверждения и
//!   TSval, опция MD5 signature, поднятие опции Timestamps;
//! * `ip_id` ([`IpIds`]): в режиме `seq` первый сгенерированный пакет обработки
//!   берёт номер оригинала, каждый следующий — на единицу больше, счёт общий для
//!   цепочки профиля; сегменты, на которые стек режет длинный пакет по MSS,
//!   нумеруются каждый;
//! * повторы — те же байты, включая `ip_id`;
//! * разрез строится по всему запросу — сегменту или собранному из сегментов
//!   блоку; `multidisorder` отправляет части с последней;
//! * у `fakedsplit` и `hostfakesplit` полное дурение получают только фейки,
//!   части разреза — лишь поднятие опции таймштампа и `ip_id`;
//! * позиции разреза задаются числом байт от начала запроса или [`Marker`] —
//!   логическим местом в запросе (`midsld`, `sniext+1`), которое
//!   [`resolve_marker`] превращает в смещение;
//! * `quic_upgrade` и `udplen` меняют датаграмму UDP: первая строит заголовок
//!   Initial второй версии из заголовка запроса, вторая меняет длину датаграммы.

use std::net::IpAddr;

use crate::config::{Action, Args, IpIdMode, Marker, SplitPos, Standard};
use crate::flow::L7;
use crate::packet::checksum;
use crate::packet::{L4, Packet, TCP_PSH, http, tls};
use crate::rng::Rng;

const TCP_ACK: u8 = 0x10;
const TCP_RST: u8 = 0x04;
/// Виды опций TCP: Window Scale, MD5 signature, TCP-AO.
const OPTION_SCALE: u8 = 3;
const OPTION_MD5: u8 = 19;
const OPTION_AO: u8 = 29;

/// Больше частей разреза не заводим: по одной на позицию плюс остаток.
pub const MAX_SPLIT_PARTS: usize = 9;

/// На сколько растёт TCP-заголовок с опцией MD5 signature: 18 байтов опции и
/// два байта выравнивания до границы слова.
pub const MD5SIG_ROOM: usize = 20;

/// Счётчик `ip_id` серии: в режиме `seq` общий для всей цепочки профиля и
/// начинающийся с `ip_id` пакета, который обрабатывается.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IpIds {
    /// Следующий номер режима `seq`; `None` — номер ещё не назначался.
    next: Option<u16>,
}

impl IpIds {
    /// `ip_id` очередного сгенерированного пакета. Для IPv6 поля `ip_id` нет —
    /// `None`; в режиме «как у оригинала» — тоже.
    pub fn assign(&mut self, mode: IpIdMode, pkt: &Packet<'_>, rng: &mut Rng) -> Option<u16> {
        if pkt.is_ipv6() {
            return None;
        }
        let original = u16::from_be_bytes([pkt.buf[4], pkt.buf[5]]);
        Some(match mode {
            IpIdMode::Seq => {
                let id = self.next.unwrap_or(original);
                self.next = Some(id.wrapping_add(1));
                id
            }
            IpIdMode::Zero => 0,
            IpIdMode::Rnd => 1 + (rng.next_u64() % 65_535) as u16,
            IpIdMode::Keep => return None,
        })
    }
}

/// Какое дурение получает элемент серии воздействия.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Fooling {
    /// Всё дурение воздействия: фейки, копия `send`, части `multisplit` и
    /// `multidisorder`.
    Full,
    /// Только поднятие опции Timestamps: части `fakedsplit` и `hostfakesplit`.
    #[default]
    TsUpOnly,
}

/// Один элемент серии воздействия: изменение пакета, сколько раз его отправить
/// и какое дурение к нему применить.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Segment<'a> {
    pub rewrite: Rewrite<'a>,
    /// Число отправок; повторы уходят одними и теми же байтами.
    pub repeats: u8,
    /// Это фейк: считается счётчиком фейков.
    pub fake: bool,
    pub fooling: Fooling,
}

/// Смещение значения опции `kind` с длиной `len` внутри TCP-заголовка.
fn option_offset(header: &[u8], kind: u8, len: usize) -> Option<usize> {
    let end = ((*header.get(12)? >> 4) as usize) * 4;
    if !(20..=header.len()).contains(&end) {
        return None;
    }
    let mut at = 20;
    while at < end {
        match header[at] {
            0 => return None, // конец опций
            1 => at += 1,     // NOP
            found => {
                let size = (*header.get(at + 1)? as usize).max(2);
                if at + size > end {
                    return None;
                }
                if found == kind && size == len {
                    return Some(at + 2);
                }
                at += size;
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
    let at = option_offset(&pkt.buf[pkt.transport..], 8, 10)? + pkt.transport;
    let value = pkt.buf.get(at..at + 4)?;
    Some(u32::from_be_bytes(value.try_into().ok()?))
}

/// MSS, названный в опциях сегмента: SYN несёт MSS своей стороны.
pub fn tcp_mss(pkt: &Packet<'_>) -> Option<u16> {
    if !matches!(pkt.l4, L4::Tcp(_)) {
        return None;
    }
    let at = option_offset(&pkt.buf[pkt.transport..], 2, 4)? + pkt.transport;
    let value = pkt.buf.get(at..at + 2)?;
    Some(u16::from_be_bytes(value.try_into().ok()?))
}

/// Значение опции Window Scale в сегменте, если она есть.
pub fn tcp_scale(pkt: &Packet<'_>) -> Option<u8> {
    let header = pkt.tcp().map(|_| &pkt.buf[pkt.transport..pkt.payload])?;
    Some(header[option_offset(header, OPTION_SCALE, 3)?])
}

/// Опция такого вида есть в сегменте — любой длины.
fn has_option(pkt: &Packet<'_>, kind: u8) -> bool {
    let Some(header) = pkt.tcp().map(|_| &pkt.buf[pkt.transport..pkt.payload]) else {
        return false;
    };
    let mut at = 20;
    while at + 2 <= header.len() {
        match header[at] {
            0 => break,
            1 => at += 1,
            found if found == kind => return true,
            _ => at += usize::from(header[at + 1]).max(2),
        }
    }
    false
}

/// Сегмент подписан опцией MD5 signature или TCP-AO: правки окна его не трогают.
pub fn authenticated(pkt: &Packet<'_>) -> bool {
    has_option(pkt, OPTION_MD5) || has_option(pkt, OPTION_AO)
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
    /// Новый номер подтверждения TCP.
    pub ack: Option<u32>,
    /// Новый признак PSH.
    pub psh: Option<bool>,
    /// Новое значение TSval TCP-таймштампа; без опции в пакете игнорируется.
    pub tsval: Option<u32>,
    /// Поднять опцию Timestamps: поставить её первой среди опций.
    pub ts_up: bool,
    /// Новый идентификатор IPv4; для IPv6 игнорируется.
    pub ip_id: Option<u16>,
    /// Добавить в TCP-заголовок опцию MD5 signature (вид 19, длина 18) с этой
    /// подписью: заголовок растёт на 18 байтов и выравнивание NOP.
    pub md5sig: Option<[u8; 16]>,
    /// Новое окно TCP (правка окна `wssize`).
    pub window: Option<u16>,
    /// Новое значение опции Window Scale; без опции в пакете игнорируется.
    pub scale: Option<u8>,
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
    // Заголовок растёт только ради опции MD5 signature.
    let md5sig = rw.md5sig.filter(|_| matches!(pkt.l4, L4::Tcp(_)));
    let header_len = pkt.payload + usize::from(md5sig.is_some()) * MD5SIG_ROOM;
    let len = header_len
        .checked_add(rw.prefix.len())?
        .checked_add(payload.len())?;
    let out = out.get_mut(..len)?;
    out[..pkt.payload].copy_from_slice(&pkt.buf[..pkt.payload]);
    if rw.ts_up {
        ts_to_top(pkt, out);
    }
    if let Some(digest) = md5sig {
        // Опция ставится после имеющихся опций; до границы 32-битных слов — два
        // нулевых байта, как у оригинала (в захвате ALT9: `13 12 … 00 00`), а не NOP.
        let at = pkt.payload;
        out[at] = 19;
        out[at + 1] = 18;
        out[at + 2..at + 18].copy_from_slice(&digest);
        out[at + 18..header_len].fill(0);
        // Опции всегда кратны четырём, поэтому с опцией в 18 байтов и двумя байтами
        // выравнивания заголовок растёт на 20.
        out[pkt.transport + 12] = (((header_len - pkt.transport) / 4) as u8) << 4;
    }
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

/// `tcp_ts_up`: опция Timestamps встаёт первой, остальные остаются на местах —
/// `NOP NOP TS` превращается в `TS NOP NOP`. Длина заголовка не меняется.
fn ts_to_top(pkt: &Packet<'_>, out: &mut [u8]) {
    let at = pkt.transport;
    let header = &mut out[at..pkt.payload];
    let Some(start) = option_offset(header, 8, 10).map(|offset| offset - 2) else {
        return;
    };
    if start <= 20 {
        return;
    }
    // Сама опция — 10 байтов; все, что стояли перед ней, переезжают на 10 дальше.
    let mut option = [0u8; 10];
    option.copy_from_slice(&header[start..start + 10]);
    header.copy_within(20..start, 30);
    header[20..30].copy_from_slice(&option);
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
    if let Some(ack) = rw.ack {
        out[at + 8..at + 12].copy_from_slice(&ack.to_be_bytes());
    }
    if let Some(psh) = rw.psh {
        let flags = if psh {
            tcp.flags | TCP_PSH
        } else {
            tcp.flags & !TCP_PSH
        };
        out[at + 13] = flags;
    }
    if let Some(window) = rw.window {
        out[at + 14..at + 16].copy_from_slice(&window.to_be_bytes());
    }
    if let Some(scale) = rw.scale {
        if let Some(offset) = option_offset(&out[at..pkt.payload], OPTION_SCALE, 3) {
            // Множитель только уменьшается — как в `wsize_rewrite` zapret2.
            if scale < out[at + offset] {
                out[at + offset] = scale;
            }
        }
    }
    let mut tsval_written = false;
    if let Some(tsval) = rw.tsval {
        if let Some(offset) = option_offset(&out[at..], 8, 10).map(|offset| at + offset) {
            out[offset..offset + 4].copy_from_slice(&tsval.to_be_bytes());
            tsval_written = true;
        }
    }
    // Сегмент не менялся — сумма и её флаг остаются исходными.
    if rw.seq.is_none()
        && rw.ack.is_none()
        && rw.md5sig.is_none()
        && rw.psh.is_none()
        && rw.window.is_none()
        && rw.scale.is_none()
        && !rw.ts_up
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

/// Подставной сброс (`wssize-first-retry`): заголовки пакета без нагрузки и без
/// опций TCP — окно 0, TTL и `ip_id` оригинала.
///
/// С `reverse` пакет идёт будто от сервера: адреса, порты и номера
/// последовательности меняются местами (`dis_reverse`), флаги — RST; иначе
/// флаги — RST+ACK. Возвращает длину записанного пакета.
pub fn forged_reset(pkt: &Packet<'_>, out: &mut [u8], reverse: bool) -> Option<usize> {
    let tcp = pkt.tcp()?;
    let len = pkt.transport + 20;
    let out = out.get_mut(..len)?;
    out[..pkt.transport].copy_from_slice(&pkt.buf[..pkt.transport]);
    // IP-заголовок с опциями или расширениями — как в оригинале.
    let (src, dst) = if reverse {
        (pkt.dst, pkt.src)
    } else {
        (pkt.src, pkt.dst)
    };
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            out[12..16].copy_from_slice(&src.octets());
            out[16..20].copy_from_slice(&dst.octets());
            out[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            out[8..24].copy_from_slice(&src.octets());
            out[24..40].copy_from_slice(&dst.octets());
            let payload_len = (len - 40) as u16;
            out[4..6].copy_from_slice(&payload_len.to_be_bytes());
        }
        _ => return None,
    }
    let at = pkt.transport;
    let mut ports = [0u8; 4];
    ports.copy_from_slice(&pkt.buf[at..at + 4]);
    if reverse {
        // Порты меняются местами.
        ports.swap(0, 2);
        ports.swap(1, 3);
    }
    out[at..at + 4].copy_from_slice(&ports);
    let (seq, ack) = if reverse {
        (tcp.ack, tcp.seq)
    } else {
        (tcp.seq, tcp.ack)
    };
    out[at + 4..at + 8].copy_from_slice(&seq.to_be_bytes());
    out[at + 8..at + 12].copy_from_slice(&ack.to_be_bytes());
    // Заголовок TCP без опций, окно 0, без срочных данных.
    out[at + 12] = 5 << 4;
    out[at + 13] = if reverse { TCP_RST } else { TCP_RST | TCP_ACK };
    out[at + 14..at + 20].fill(0);
    if !pkt.is_ipv6() {
        out[10..12].fill(0);
        let header_len = (out[0] & 0x0F) as usize * 4;
        let sum = checksum::ipv4_header(&out[..header_len])?;
        out[10..12].copy_from_slice(&sum.to_be_bytes());
    }
    let sum = checksum::tcp(src, dst, &out[at..])?;
    out[at + 16..at + 18].copy_from_slice(&sum.to_be_bytes());
    Some(len)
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

/// Дурение воздействия к изменению пакета: сдвиги номера последовательности,
/// подтверждения и TSval, подпись MD5, поднятие опции Timestamps.
///
/// `None` — дурение по таймштампу задано, а опции Timestamps в сегменте нет.
/// Оригинал такой пакет всё равно отправляет (в его журнале — «timestamp tcp
/// option not present»); движок не отправляет: фейк дошёл бы до сервера.
pub fn fooling<'a>(
    which: Fooling,
    standard: &Standard,
    pkt: &Packet<'_>,
    rng: &mut Rng,
    mut rw: Rewrite<'a>,
) -> Option<Rewrite<'a>> {
    if which == Fooling::TsUpOnly {
        rw.ts_up = standard.tcp_ts_up;
        return Some(rw);
    }
    let Some(tcp) = pkt.tcp() else {
        return Some(rw);
    };
    if let Some(delta) = standard.tcp_seq {
        rw.seq = Some(rw.seq.unwrap_or(tcp.seq).wrapping_add(delta as u32));
    }
    if let Some(delta) = standard.tcp_ack {
        rw.ack = Some(rw.ack.unwrap_or(tcp.ack).wrapping_add(delta as u32));
    }
    if let Some(delta) = standard.tcp_ts {
        rw.tsval = Some(tcp_tsval(pkt)?.wrapping_add(delta as u32));
    }
    if standard.tcp_md5 && rw.md5sig.is_none() {
        // Подпись своя у каждого фейка; повторы — те же байты.
        let mut digest = [0u8; 16];
        rng.fill(&mut digest);
        rw.md5sig = Some(digest);
    }
    rw.ts_up = standard.tcp_ts_up;
    Some(rw)
}

/// Смещение маркера в запросе вида `kind`.
///
/// `None` — маркер к этому запросу неприменим (не тот протокол, имени хоста
/// нет) или вышел за пределы запроса. Числовая позиция — это смещение от
/// начала: маркер `N` режет после N байт.
pub fn resolve_marker(request: &[u8], kind: L7, pos: SplitPos) -> Option<usize> {
    // Нулевая и лежащие за пределами запроса позиции не годятся.
    let inside = |at: usize| (0 < at && at < request.len()).then_some(at);
    if let Some(at) = pos.absolute() {
        return inside(at);
    }
    // Начало имени хоста и его длина.
    let host = || -> Option<(usize, usize)> {
        match kind {
            L7::Http => http::request_host_at(request),
            // Имени нет — маркеры имени неприменимы, даже если расширение на месте.
            L7::Tls => tls::client_hello_sni_at(request)
                .filter(|(_, host)| !host.is_empty())
                .map(|(_, host)| {
                    (
                        host.as_ptr() as usize - request.as_ptr() as usize,
                        host.len(),
                    )
                }),
            _ => None,
        }
    };
    match pos.marker? {
        Marker::Method if kind == L7::Http => http::method_offset(request)?
            .checked_add_signed(pos.offset as isize)
            .and_then(inside),
        Marker::SniExt if kind == L7::Tls => tls::client_hello_sni_at(request)?
            .0
            .checked_add_signed(pos.offset as isize)
            .and_then(inside),
        Marker::Method | Marker::SniExt => None,
        marker => {
            let (at, len) = host()?;
            let base = match marker {
                Marker::Host => at,
                Marker::EndHost => at + len,
                // Домена второго уровня нет — маркер неприменим.
                _ => {
                    let (start, len) = second_level(&request[at..at + len])?;
                    match marker {
                        Marker::Sld => at + start,
                        Marker::EndSld => at + start + len,
                        // Середина домена; из одной буквы — байт за ней.
                        _ if len == 1 => at + start + 1,
                        _ => at + start + len / 2,
                    }
                }
            };
            base.checked_add_signed(pos.offset as isize)
                .and_then(inside)
        }
    }
}

/// Домен второго уровня в имени хоста: смещение и длина. `None` — точки нет.
fn second_level(host: &[u8]) -> Option<(usize, usize)> {
    let end = host.iter().rposition(|&byte| byte == b'.')?;
    let start = host[..end]
        .iter()
        .rposition(|&byte| byte == b'.')
        .map_or(0, |at| at + 1);
    Some((start, end - start))
}

/// Позиции разреза запроса: числа и найденные в запросе маркеры — без
/// повторов, по возрастанию; возвращает их число.
///
/// Маркер, не нашедшийся в запросе, и позиция за его пределами пропускаются.
fn resolve_positions(
    request: &[u8],
    kind: L7,
    wanted: &[SplitPos],
    out: &mut [usize; crate::config::MAX_SPLIT_POSITIONS],
) -> usize {
    let mut count = 0;
    for &pos in wanted {
        let Some(at) = resolve_marker(request, kind, pos) else {
            continue;
        };
        if out[..count].contains(&at) {
            continue;
        }
        out[count] = at;
        count += 1;
    }
    out[..count].sort_unstable();
    count
}

/// Разрезает запрос в позициях воздействия — `multisplit` и `multidisorder`
/// (та отправляет части с последней).
///
/// `request` — весь запрос: сегмент целиком или блок, собранный из сегментов;
/// `origin` — номер последовательности его первого байта; `header_len` — длина
/// заголовков пакета, по которому строятся части.
///
/// Первая часть получает перекрытие: перед ней пишутся байты шаблона, а номер
/// последовательности сдвигается назад на длину перекрытия. Когда MSS потока
/// известен, перекрытие сохраняется всегда: часть длиннее MSS уйдёт сегментами
/// ([`segment`]), как её разбил бы стек. Без MSS негабаритную часть нечем
/// разрезать, и перекрытие отменяется, если первая часть вместе с ним не
/// влезает в MTU, — так делает zapret под Linux.
///
/// Возвращает число частей в порядке номеров; `None` — разрезать нечего.
pub fn multisplit<'a>(
    request: &'a [u8],
    origin: u32,
    kind: L7,
    args: &'a Args,
    header_len: usize,
    mss: Option<u16>,
    out: &mut [Rewrite<'a>; MAX_SPLIT_PARTS],
) -> Option<usize> {
    let mut positions = [0usize; crate::config::MAX_SPLIT_POSITIONS];
    let count = resolve_positions(request, kind, &args.positions, &mut positions);
    split_at(
        request,
        origin,
        args,
        header_len,
        mss,
        &positions[..count],
        out,
    )
}

/// Разрезает запрос в заданных позициях. Число частей или `None`, если позиций нет.
fn split_at<'a>(
    request: &'a [u8],
    origin: u32,
    args: &'a Args,
    header_len: usize,
    mss: Option<u16>,
    positions: &[usize],
    out: &mut [Rewrite<'a>; MAX_SPLIT_PARTS],
) -> Option<usize> {
    let first_pos = *positions.first()?;

    // Без MSS потока негабаритную часть нечем разрезать — перекрытие отменяется, если
    // первая часть вместе с ним не влезает в MTU. С MSS часть уйдёт сегментами по [`segment`].
    let overlap = match mss {
        Some(_) => args.overlap.len(),
        None if header_len + args.overlap.len() + first_pos <= args.mtu => args.overlap.len(),
        None => 0,
    };

    let mut start = 0usize;
    for (index, part) in out.iter_mut().enumerate().take(positions.len() + 1) {
        let end = positions.get(index).copied().unwrap_or(request.len());
        let first = index == 0;
        *part = Rewrite {
            payload: Some(&request[start..end]),
            prefix: &args.overlap[..if first { overlap } else { 0 }],
            seq: Some(if first {
                origin.wrapping_sub(overlap as u32)
            } else {
                origin.wrapping_add(start as u32)
            }),
            ..Rewrite::default()
        };
        start = end;
    }
    Some(positions.len() + 1)
}

/// Элементов в серии `fakedsplit`: фейк, оригинал и снова фейк на каждую из двух частей.
pub const FAKEDSPLIT_SEGMENTS: usize = 6;

/// Заполняет `out` шаблоном по кругу; пустой шаблон даёт нули.
pub fn fill_pattern(out: &mut [u8], pattern: &[u8]) {
    if pattern.is_empty() {
        out.fill(0);
        return;
    }
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = pattern[index % pattern.len()];
    }
}

/// Позиция разреза для [`fakedsplit`]: первый маркер списка, без `pos` — после
/// второго байта. `resolve_pos` в zapret2 читает одно место, а не список, и
/// неразрешённый маркер значит, что разреза нет. `None` — маркер не нашёлся.
fn fakedsplit_position(request: &[u8], kind: L7, args: &Args) -> Option<usize> {
    let first = args
        .positions
        .first()
        .copied()
        .unwrap_or_else(|| SplitPos::after(2));
    resolve_marker(request, kind, first)
}

/// Режим `fakedsplit`: разрез в одной позиции, а вокруг каждой части — фейки
/// из шаблона той же длины и с тем же смещением внутри шаблона. Серия для
/// разреза в позиции `p`: фейк первой части ×`repeats`, первая часть, снова
/// фейк, фейк второй части ×`repeats`, вторая часть, снова фейк; элементы
/// `nofake1`–`nofake4` снимаются. Полное дурение — только у фейков.
///
/// `pattern` — шаблон, развёрнутый на длину запроса ([`fill_pattern`]).
///
/// Возвращает число элементов; `None` — запрос пуст, маркер не нашёлся или
/// шаблон другого размера: тогда разреза нет, запрос проходит как есть.
#[allow(clippy::too_many_arguments)]
pub fn fakedsplit<'a>(
    request: &'a [u8],
    origin: u32,
    kind: L7,
    action: &'a Action,
    pattern: &'a [u8],
    header_len: usize,
    mss: Option<u16>,
    out: &mut [Segment<'a>; FAKEDSPLIT_SEGMENTS],
) -> Option<usize> {
    let args = &action.args;
    if request.is_empty() || pattern.len() != request.len() {
        return None;
    }
    let at = fakedsplit_position(request, kind, args)?;
    let mut parts = [Rewrite::default(); MAX_SPLIT_PARTS];
    let count = split_at(request, origin, args, header_len, mss, &[at], &mut parts)?;
    let mut written = 0;
    let mut put = |rewrite: Rewrite<'a>, repeats: u8, fake: bool| {
        out[written] = Segment {
            rewrite,
            repeats,
            fake,
            fooling: if fake {
                Fooling::Full
            } else {
                Fooling::TsUpOnly
            },
        };
        written += 1;
    };
    for (index, part) in parts[..count].iter().enumerate() {
        // Смещение части в запросе: у первой — ноль, у второй — позиция разреза.
        let from = if index == 0 { 0 } else { at };
        let len = part.payload.unwrap_or(&[]).len();
        let fake = Rewrite {
            seq: Some(origin.wrapping_add(from as u32)),
            payload: Some(&pattern[from..from + len]),
            ttl: args.fake_ttl,
            ..Rewrite::default()
        };
        if !args.nofake[2 * index] {
            put(fake, action.standard.repeats, true);
        }
        put(*part, 1, false);
        if !args.nofake[2 * index + 1] {
            put(fake, action.standard.repeats, true);
        }
    }
    Some(written)
}

/// Опция TCP Fast Open в сегменте: новая (вид 34) или старая (вид 254 с сигнатурой).
pub fn has_fastopen(pkt: &Packet<'_>) -> bool {
    let Some(header) = pkt.tcp().map(|_| &pkt.buf[pkt.transport..pkt.payload]) else {
        return false;
    };
    let mut at = 20;
    while at + 2 <= header.len() {
        match header[at] {
            0 => break,
            1 => at += 1,
            34 => return true,
            254 if header[at + 1] >= 4 && header.get(at + 2..at + 4) == Some(&[0xF9, 0x89]) => {
                return true;
            }
            _ => at += usize::from(header[at + 1]).max(2),
        }
    }
    false
}

/// Домены верхнего уровня для случайного чужого имени — как в zapret.
const TLD: [&str; 6] = ["com", "org", "net", "edu", "gov", "biz"];

fn letter(rng: &mut Rng) -> u8 {
    b'a' + (rng.next_u64() % 26) as u8
}

fn alnum(rng: &mut Rng) -> u8 {
    let pick = rng.next_u64() % 36;
    if pick < 10 {
        b'0' + pick as u8
    } else {
        b'a' + (pick - 10) as u8
    }
}

/// Чужое имя хоста длиной с настоящее — для фейка `hostfakesplit` (`genhost`).
/// Пишется в `out` и возвращается срезом; `None` — настоящее имя пустое или
/// буфер короток.
///
/// С шаблоном (`host`) справа стоит он: имя длиннее шаблона на два и больше
/// дополняется слева случайными знаками через точку («www.networksolutions.com»
/// → «h8xmdba4tv7a.google.com»), на один — пустым поддоменом («.google.com»),
/// не длиннее — берётся конец шаблона («habr.com» → «gle.com»). Без шаблона имя
/// случайное из `[a-z0-9]`, с точкой и известным TLD в конце, если влезает.
pub fn fake_host<'a>(
    host: &[u8],
    template: Option<&[u8]>,
    rng: &mut Rng,
    out: &'a mut [u8],
) -> Option<&'a [u8]> {
    let len = host.len();
    let out = out.get_mut(..len)?;
    match template {
        Some(template) if len <= template.len() => {
            out.copy_from_slice(&template[template.len() - len..]);
        }
        Some(template) if len == template.len() + 1 => {
            out[0] = b'.';
            out[1..].copy_from_slice(template);
        }
        Some(template) => {
            // Случайные знаки, точка, шаблон.
            let random = len - template.len() - 1;
            out[random] = b'.';
            out[random + 1..].copy_from_slice(template);
            out[0] = letter(rng);
            for byte in &mut out[1..random] {
                *byte = alnum(rng);
            }
        }
        None => {
            out[0] = letter(rng);
            for byte in &mut out[1..] {
                *byte = alnum(rng);
            }
            if len >= 7 {
                out[len - 4] = b'.';
                let tld = TLD[(rng.next_u64() % TLD.len() as u64) as usize];
                out[len - 3..].copy_from_slice(tld.as_bytes());
            }
        }
    }
    Some(out)
}

/// Элементов в серии `hostfakesplit`: начало, фейк имени, имя (двумя частями
/// с `midhost`), снова фейк имени, хвост.
pub const HOSTFAKESPLIT_SEGMENTS: usize = 6;

/// Имя хоста в запросе: смещение и длина. `None` — имени нет.
///
/// Имя может заканчиваться последним байтом запроса, поэтому конец берётся
/// как «последний байт имени плюс один» — у оригинала `host,endhost-1`.
pub fn host_span(request: &[u8], kind: L7) -> Option<(usize, usize)> {
    let at = resolve_marker(request, kind, SplitPos::at(Marker::Host))?;
    let last = resolve_marker(
        request,
        kind,
        SplitPos {
            marker: Some(Marker::EndHost),
            offset: -1,
        },
    )?;
    Some((at, last + 1 - at))
}

/// Режим `hostfakesplit`: запрос режется на начало, имя хоста и хвост, а имя
/// уходит отдельным сегментом вперемешку с фейком чужого имени той же длины.
/// Серия: начало, фейк имени ×`repeats`, настоящее имя (с `midhost` — двумя
/// частями), снова фейк имени, хвост. Полное дурение — только у фейков.
///
/// `forged_host` — чужое имя длиной с настоящее ([`fake_host`]). `None` — имени
/// в запросе нет или чужое имя другой длины.
pub fn hostfakesplit<'a>(
    request: &'a [u8],
    origin: u32,
    kind: L7,
    action: &Action,
    forged_host: &'a [u8],
    out: &mut [Segment<'a>; HOSTFAKESPLIT_SEGMENTS],
) -> Option<usize> {
    let args = &action.args;
    let (at, len) = host_span(request, kind)?;
    if forged_host.len() != len {
        return None;
    }
    // Часть запроса: исходные заголовки, номер последовательности со сдвигом части.
    let original = |data: &'a [u8], offset: usize| Segment {
        rewrite: Rewrite {
            payload: Some(data),
            seq: Some(origin.wrapping_add(offset as u32)),
            ..Rewrite::default()
        },
        repeats: 1,
        fake: false,
        fooling: Fooling::TsUpOnly,
    };
    let forged = Segment {
        rewrite: Rewrite {
            seq: Some(origin.wrapping_add(at as u32)),
            payload: Some(forged_host),
            ttl: args.fake_ttl,
            ..Rewrite::default()
        },
        repeats: action.standard.repeats,
        fake: true,
        fooling: Fooling::Full,
    };
    // `midhost` режет имя изнутри; вне имени не действует.
    let mid = args
        .midhost
        .and_then(|pos| resolve_marker(request, kind, pos))
        .filter(|&mid| at < mid && mid < at + len);
    let mut count = 0;
    let mut put = |segment: Segment<'a>| {
        out[count] = segment;
        count += 1;
    };
    put(original(&request[..at], 0));
    if !args.nofake[0] {
        put(forged);
    }
    if let Some(mid) = mid {
        put(original(&request[at..mid], at));
        put(original(&request[mid..at + len], mid));
    } else {
        put(original(&request[at..at + len], at));
    }
    if !args.nofake[1] {
        put(forged);
    }
    put(original(&request[at + len..], at + len));
    Some(count)
}

/// Сколько данных нагрузки влезает в сегмент, построенный по этому пакету:
/// MSS потока минус TCP-опции сегмента (MSS считают для заголовка без опций).
/// `None` — MSS потока неизвестен.
pub fn segment_room(mss: Option<u16>, pkt: &Packet<'_>) -> Option<usize> {
    let options = usize::from(pkt.tcp().map_or(0, |tcp| tcp.header_len.saturating_sub(20)));
    mss.map(|mss| usize::from(mss).saturating_sub(options).max(1))
}

/// Делит данные изменения — приставку и нагрузку — на сегменты не длиннее `mss`,
/// как их разбил бы стек: сегмент длиннее MSS до провода не доходит.
///
/// `origin` — исходный номер последовательности сегмента: для изменений без
/// своего номера каждый кусок получает `origin` плюс смещение куска. Нагрузка
/// `None` (исходная) не делится — возвращается одно целое изменение.
pub fn segment<'a>(
    rewrite: &Rewrite<'a>,
    origin: u32,
    mss: usize,
) -> impl Iterator<Item = Rewrite<'a>> + 'a {
    let whole = rewrite.payload.is_none();
    let prefix = rewrite.prefix;
    let payload = rewrite.payload.unwrap_or(&[]);
    let total = prefix.len() + payload.len();
    let step = mss.max(1);
    let seq = rewrite.seq.unwrap_or(origin);
    let base = *rewrite;
    // Часть данных `data`, лежащих в потоке изменения со смещением `at`, попадающая в [start, end).
    fn piece(data: &[u8], at: usize, start: usize, end: usize) -> &[u8] {
        let from = start.saturating_sub(at);
        let to = end.min(at + data.len()).saturating_sub(at);
        data.get(from..to.max(from)).unwrap_or(&[])
    }
    (0..total.div_ceil(step).max(1)).map(move |index| {
        let start = index * step;
        let end = (start + step).min(total);
        Rewrite {
            payload: if whole {
                None
            } else {
                Some(piece(payload, prefix.len(), start, end))
            },
            prefix: piece(prefix, 0, start, end),
            seq: Some(seq.wrapping_add(start as u32)),
            ..base
        }
    })
}

/// Длина датаграммы воздействия `quic-upgrade`.
pub const QUIC_UPGRADE_LEN: usize = 1200;

/// Нагрузка воздействия `quic-upgrade` — в начало буфера `out`: заголовок
/// Initial второй версии (`d0 6b 33 43 cf`) с теми же DCID и SCID, что у
/// датаграммы Initial первой версии `datagram`, и нули до 1200 байт.
///
/// `None` — датаграмма не подходит: не Initial первой версии, длина DCID вне
/// 8..20, длина SCID больше 20 или заголовок обрезан. Воздействия нет.
pub fn quic_upgrade<'a>(datagram: &[u8], out: &'a mut [u8]) -> Option<&'a mut [u8]> {
    // Версия — байты 1–5, за ней длина DCID.
    let version = datagram.get(1..6)?;
    if version[..4] != [0, 0, 0, 1] {
        return None;
    }
    let dcid = usize::from(datagram[5]);
    if !(8..=20).contains(&dcid) {
        return None;
    }
    let scid = usize::from(*datagram.get(6 + dcid)?);
    if scid > 20 {
        return None;
    }
    // Заголовок Initial: первый байт, версия, длина и DCID, длина и SCID.
    let header = 7 + dcid + scid;
    let request = datagram.get(..header)?;
    let out = out.get_mut(..QUIC_UPGRADE_LEN)?;
    out[..5].copy_from_slice(&[0xd0, 0x6b, 0x33, 0x43, 0xcf]);
    out[5..header].copy_from_slice(&request[5..]);
    out[header..].fill(0);
    Some(out)
}

/// Нагрузка воздействия `udplen` — в начало буфера `out`: датаграмма,
/// удлинённая на `increment` байт узором `pattern` (пустой — нули) или
/// укороченная на них. Длина датаграммы должна укладываться в `min`..=`max`
/// (0 — без границы).
///
/// `None` — длина вне пределов, приращение нулевое или датаграмма укоротилась
/// бы до нуля: оригинал датаграмму не меняет.
pub fn udplen<'a>(
    datagram: &[u8],
    increment: i32,
    min: usize,
    max: usize,
    pattern: &[u8],
    out: &'a mut [u8],
) -> Option<&'a mut [u8]> {
    if (min > 0 && datagram.len() < min) || (max > 0 && datagram.len() > max) {
        return None;
    }
    let len = match increment.cmp(&0) {
        std::cmp::Ordering::Greater => datagram.len() + increment as usize,
        std::cmp::Ordering::Less => {
            let len = datagram.len() as i64 + i64::from(increment);
            if len < 1 {
                return None;
            }
            len as usize
        }
        std::cmp::Ordering::Equal => return None,
    };
    let out = out.get_mut(..len)?;
    let kept = len.min(datagram.len());
    out[..kept].copy_from_slice(&datagram[..kept]);
    fill_pattern(&mut out[kept..], pattern);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ActionKind, MAX_FAKE_LEN};
    use crate::testutil;

    fn packet(payload: &[u8]) -> Vec<u8> {
        testutil::tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51_000, 443, 7, true, payload)
    }

    fn args(tune: impl FnOnce(&mut Args)) -> Args {
        let mut args = Args::default();
        tune(&mut args);
        args
    }

    /// Воздействие с правками аргументов и повторами — как в профилях сборки.
    fn action(kind: ActionKind, tune: impl FnOnce(&mut Action)) -> Action {
        let mut action = Action::new(kind);
        tune(&mut action);
        action
    }

    #[test]
    fn ip_id_starts_from_the_original_and_is_shared() {
        let bytes = packet(&[0x17, 0x03, 0x03, 0x00, 0x10, 0xAA]);
        let pkt = Packet::parse(&bytes).unwrap();
        let original = u16::from_be_bytes([bytes[4], bytes[5]]);
        let mut rng = Rng::new(7);
        let mut ids = IpIds::default();
        // Первый сгенерированный пакет — с ip_id оригинала, дальше — по единице.
        assert_eq!(ids.assign(IpIdMode::Seq, &pkt, &mut rng), Some(original));
        assert_eq!(
            ids.assign(IpIdMode::Seq, &pkt, &mut rng),
            Some(original + 1)
        );
        // Режимы других воздействий счёт не трогают.
        assert_eq!(ids.assign(IpIdMode::Zero, &pkt, &mut rng), Some(0));
        assert_eq!(ids.assign(IpIdMode::Keep, &pkt, &mut rng), None);
        let rnd = ids.assign(IpIdMode::Rnd, &pkt, &mut rng).unwrap();
        assert!((1..=65_535).contains(&rnd));
        assert_eq!(
            ids.assign(IpIdMode::Seq, &pkt, &mut rng),
            Some(original + 2)
        );
        assert_eq!(tcp_tsval(&pkt), None);
        // Переполнение номера — wrap.
        let mut edge = IpIds { next: Some(0xFFFF) };
        assert_eq!(edge.assign(IpIdMode::Seq, &pkt, &mut rng), Some(0xFFFF));
        assert_eq!(edge.assign(IpIdMode::Seq, &pkt, &mut rng), Some(0));
    }

    #[test]
    fn ipv6_has_no_ip_id() {
        let bytes = testutil::tcp_ipv6(&[0x16]);
        let pkt = Packet::parse(&bytes).unwrap();
        let mut ids = IpIds::default();
        let mut rng = Rng::new(7);
        assert_eq!(ids.assign(IpIdMode::Seq, &pkt, &mut rng), None);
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
    fn mss_is_read_from_the_options() {
        // Опции: NOP, MSS (вид 2, длина 4, значение 1460), NOP, NOP, NOP — 8 байтов.
        let mut bytes = packet(&[0x16, 0x03]);
        bytes.splice(40..40, [1, 2, 4, 0x05, 0xB4, 1, 1, 1]);
        let total = u16::from_be_bytes([bytes[2], bytes[3]]) + 8;
        bytes[2..4].copy_from_slice(&total.to_be_bytes());
        bytes[32] = 0x70;
        testutil::fix_checksums(&mut bytes);
        let pkt = Packet::parse(&bytes).unwrap();
        assert_eq!(tcp_mss(&pkt), Some(1460));
        assert_eq!(tcp_tsval(&pkt), None);
        // Без опций MSS нет; для UDP-пакета — тоже.
        assert_eq!(tcp_mss(&Packet::parse(&packet(&[0x16])).unwrap()), None);
        assert_eq!(
            tcp_mss(
                &Packet::parse(&testutil::udp_ipv4(
                    [1, 1, 1, 1],
                    [2, 2, 2, 2],
                    1,
                    443,
                    &[0]
                ))
                .unwrap()
            ),
            None
        );
    }

    #[test]
    fn overlap_without_mss_follows_the_mtu() {
        // Перекрытие 681 байт и первая часть в 1 байт, как в профиле youtube.
        fn first<'a>(request: &'a [u8], args: &'a Args, mss: Option<u16>) -> Rewrite<'a> {
            let mut parts = [Rewrite::default(); MAX_SPLIT_PARTS];
            assert_eq!(
                multisplit(request, 1000, L7::Unknown, args, 40, mss, &mut parts),
                Some(2)
            );
            parts[0]
        }
        let payload = [0x16u8; 200];
        let mut cfg = args(|a| {
            a.positions = vec![SplitPos::after(1)];
            a.overlap = vec![0xAA; 681];
        });
        // MSS неизвестен: предел — MTU без заголовков; перекрытие влезает.
        assert_eq!(first(&payload, &cfg, None).prefix.len(), 681);
        assert_eq!(first(&payload, &cfg, None).seq, Some(1000 - 681));
        // Не влезает в MTU — отменяется: негабаритную часть нечем разрезать.
        cfg.mtu = 600;
        let part = first(&payload, &cfg, None);
        assert_eq!(part.prefix.len(), 0);
        assert_eq!(part.seq, Some(1000));
        assert_eq!(part.payload, Some(&payload[..1]));
        // MSS известен — перекрытие остаётся при любом размере: часть уйдёт сегментами.
        assert_eq!(first(&payload, &cfg, Some(536)).prefix.len(), 681);
    }

    #[test]
    fn segment_room_excludes_the_tcp_options() {
        // Сегмент без опций вмещает весь MSS; с таймштампами (12 байтов) — на 12 меньше.
        let bytes = packet(&[0x16]);
        let plain = Packet::parse(&bytes).unwrap();
        assert_eq!(segment_room(Some(536), &plain), Some(536));
        let with_options = testutil::tcp_ipv4_with_timestamp(
            [10, 0, 0, 2],
            [1, 2, 3, 4],
            51_000,
            443,
            7,
            1,
            0,
            true,
            &[0x16],
        );
        let pkt = Packet::parse(&with_options).unwrap();
        assert_eq!(segment_room(Some(536), &pkt), Some(524));
        assert_eq!(segment_room(None, &pkt), None);
    }

    #[test]
    fn segments_never_exceed_the_mss() {
        let payload = [0x16u8; 200];
        let cfg = args(|a| {
            a.positions = vec![SplitPos::after(1)];
            a.overlap = vec![0xAA; 681];
        });
        let mut parts = [Rewrite::default(); MAX_SPLIT_PARTS];
        assert_eq!(
            multisplit(&payload, 1000, L7::Unknown, &cfg, 40, Some(536), &mut parts),
            Some(2)
        );

        // Часть с перекрытием: 681 + 1 байт — два сегмента, как их разбил бы стек при MSS 536.
        let pieces: Vec<Rewrite<'_>> = segment(&parts[0], 1000, 536).collect();
        assert_eq!(pieces.len(), 2);
        assert_eq!(pieces[0].prefix.len(), 536);
        assert_eq!(pieces[0].payload, Some(&[][..]));
        assert_eq!(pieces[1].prefix.len(), 145);
        assert_eq!(pieces[1].payload, Some(&payload[..1]));
        // Номера последовательности идут подряд от сдвинутого назад начала.
        assert_eq!(pieces[0].seq, Some(1000 - 681));
        assert_eq!(pieces[1].seq, Some(1000 - (681 - 536)));
        // Склеенные куски дают те же данные, что и целая часть.
        let whole: Vec<u8> = parts[0]
            .prefix
            .iter()
            .chain(parts[0].payload.unwrap())
            .copied()
            .collect();
        let glued: Vec<u8> = pieces
            .iter()
            .flat_map(|piece| piece.prefix.iter().chain(piece.payload.unwrap()))
            .copied()
            .collect();
        assert_eq!(glued, whole);
        // Остаток разреза влезает целиком: один сегмент без изменений, кроме номера.
        let pieces: Vec<Rewrite<'_>> = segment(&parts[1], 1000, 536).collect();
        assert_eq!(pieces.len(), 1);
        assert_eq!(pieces[0].payload, Some(&payload[1..]));
        assert_eq!(pieces[0].seq, Some(1001));

        // Фейк в 661 байт: два сегмента с исходного номера последовательности, прочее — как у фейка.
        let blob = [0xBBu8; 661];
        let fake = Rewrite {
            payload: Some(&blob),
            ip_id: Some(7),
            ttl: Some(9),
            ..Rewrite::default()
        };
        let pieces: Vec<Rewrite<'_>> = segment(&fake, 1000, 536).collect();
        assert_eq!(pieces.len(), 2);
        assert_eq!(pieces[0].payload, Some(&blob[..536]));
        assert_eq!(pieces[1].payload, Some(&blob[536..]));
        assert_eq!(
            (pieces[0].seq, pieces[1].seq),
            (Some(1000), Some(1000 + 536))
        );
        assert_eq!((pieces[0].ip_id, pieces[0].ttl), (Some(7), Some(9)));
        // Всё влезает — один сегмент; исходная нагрузка не делится.
        assert_eq!(segment(&fake, 1000, 1460).count(), 1);
        assert_eq!(segment(&Rewrite::default(), 1000, 536).count(), 1);
    }

    #[test]
    fn fooling_shifts_numbers_timestamp_and_signature() {
        let payload = [0x16, 0x03, 0x01];
        let bytes = testutil::tcp_ipv4_with_timestamp(
            [10, 0, 0, 2],
            [1, 2, 3, 4],
            51_000,
            443,
            7,
            0x0A0B_0C0D,
            0x1122,
            true,
            &payload,
        );
        let pkt = Packet::parse(&bytes).unwrap();
        let tcp = pkt.tcp().unwrap();
        let mut rng = Rng::new(5);
        let plain = Standard::default();
        let unchanged = fooling(Fooling::Full, &plain, &pkt, &mut rng, Rewrite::default()).unwrap();
        assert_eq!(unchanged, Rewrite::default());
        // Как в сборке: tcp_seq=-10000, tcp_ack=-66000, tcp_ts=-600000, tcp_md5, tcp_ts_up.
        let full = action(ActionKind::Fake, |a| {
            a.standard.tcp_seq = Some(-10_000);
            a.standard.tcp_ack = Some(-66_000);
            a.standard.tcp_ts = Some(-600_000);
            a.standard.tcp_md5 = true;
            a.standard.tcp_ts_up = true;
        })
        .standard;
        let rw = fooling(Fooling::Full, &full, &pkt, &mut rng, Rewrite::default()).unwrap();
        assert_eq!(rw.seq, Some(tcp.seq.wrapping_sub(10_000)));
        assert_eq!(rw.ack, Some(tcp.ack.wrapping_sub(66_000)));
        assert_eq!(rw.tsval, Some(0x0A0B_0C0Du32.wrapping_sub(600_000)));
        assert!(rw.md5sig.is_some() && rw.ts_up);
        // Сдвиг складывается с уже заданным номером; подпись своя у каждого пакета.
        let shifted = fooling(
            Fooling::Full,
            &full,
            &pkt,
            &mut rng,
            Rewrite {
                seq: Some(tcp.seq.wrapping_add(5)),
                md5sig: Some([1; 16]),
                ..Rewrite::default()
            },
        )
        .unwrap();
        assert_eq!(shifted.seq, Some(tcp.seq.wrapping_sub(9_995)));
        assert_eq!(shifted.md5sig, Some([1; 16]), "готовую подпись не меняет");
        let again = fooling(Fooling::Full, &full, &pkt, &mut rng, Rewrite::default()).unwrap();
        assert_ne!(rw.md5sig, again.md5sig);
        // Части fakedsplit и hostfakesplit получают только поднятие опции.
        let part = fooling(Fooling::TsUpOnly, &full, &pkt, &mut rng, Rewrite::default()).unwrap();
        assert_eq!(
            part,
            Rewrite {
                ts_up: true,
                ..Rewrite::default()
            }
        );
        // Дурение по таймштампу без опции Timestamps — пакет не отправляется.
        let plain = packet(&payload);
        let bare = Packet::parse(&plain).unwrap();
        let ts = action(ActionKind::Fake, |a| a.standard.tcp_ts = Some(-600_000)).standard;
        assert!(fooling(Fooling::Full, &ts, &bare, &mut rng, Rewrite::default()).is_none());
        // Сдвиги без таймштампа работают и без опции.
        let numbers = action(ActionKind::Fake, |a| a.standard.tcp_seq = Some(2)).standard;
        assert_eq!(
            fooling(Fooling::Full, &numbers, &bare, &mut rng, Rewrite::default())
                .unwrap()
                .seq,
            Some(bare.tcp().unwrap().seq + 2)
        );
    }

    #[test]
    fn timestamp_option_moves_to_the_top_of_the_header() {
        let payload = [0x16, 0x03, 0x01];
        // Заголовок 20 (IP) + 20 (TCP) + 12 опций (NOP, NOP, Timestamps) = 52.
        let bytes = testutil::tcp_ipv4_with_timestamp(
            [10, 0, 0, 2],
            [1, 2, 3, 4],
            51_000,
            443,
            7,
            0x0A0B_0C0D,
            0x1122_3344,
            true,
            &payload,
        );
        let pkt = Packet::parse(&bytes).unwrap();
        assert_eq!(
            &bytes[40..52],
            &[1, 1, 8, 10, 0x0A, 0x0B, 0x0C, 0x0D, 0x11, 0x22, 0x33, 0x44]
        );
        let mut out = [0u8; 128];
        let result = rewrite(
            &pkt,
            &mut out,
            Rewrite {
                ts_up: true,
                ..Rewrite::default()
            },
        )
        .unwrap();
        assert_eq!(result.len, bytes.len());
        // TS NOP NOP: опция встала первой, остальные остались на местах, длина заголовка та же.
        assert_eq!(
            &out[40..52],
            &[8, 10, 0x0A, 0x0B, 0x0C, 0x0D, 0x11, 0x22, 0x33, 0x44, 1, 1]
        );
        assert_eq!(out[32] >> 4, 8, "длина TCP-заголовка не изменилась");
        let copy = Packet::parse(&out[..result.len]).unwrap();
        assert_eq!(copy.payload(), &payload);
        assert_eq!(tcp_tsval(&copy), Some(0x0A0B_0C0D));
        assert_eq!(result.checksums.tcp, Some(true), "опции входят в сумму TCP");
        assert!(copy.tcp().unwrap().flags & TCP_PSH != 0);
        assert!(testutil::checksums_valid(&out[..result.len]));
        // Уже первая — не трогается; без опции — нечего поднимать.
        let lifted = out[..result.len].to_vec();
        let copy = Packet::parse(&lifted).unwrap();
        let once = rewrite(
            &copy,
            &mut out,
            Rewrite {
                ts_up: true,
                ..Rewrite::default()
            },
        )
        .unwrap();
        assert_eq!(&out[..once.len], &lifted[..]);
        let plain = testutil::tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51_000, 443, 7, true, &payload);
        let bare = Packet::parse(&plain).unwrap();
        let same = rewrite(
            &bare,
            &mut out,
            Rewrite {
                ts_up: true,
                ..Rewrite::default()
            },
        )
        .unwrap();
        assert_eq!(&out[..same.len], &plain[..]);
    }

    #[test]
    fn md5sig_option_grows_the_tcp_header() {
        let payload = [0x16, 0x03, 0x01];
        // Заголовок 20 (IP) + 20 (TCP) + 12 опций (NOP, NOP, Timestamps) = 52.
        let bytes = testutil::tcp_ipv4_with_timestamp(
            [10, 0, 0, 2],
            [1, 2, 3, 4],
            51_000,
            443,
            7,
            1,
            0,
            true,
            &payload,
        );
        let pkt = Packet::parse(&bytes).unwrap();
        let digest = [0xABu8; 16];
        let rewrite_with = Rewrite {
            md5sig: Some(digest),
            ..Rewrite::default()
        };
        let mut out = [0u8; 128];
        let result = rewrite(&pkt, &mut out, rewrite_with).unwrap();
        assert_eq!(result.len, bytes.len() + MD5SIG_ROOM);
        let copy = Packet::parse(&out[..result.len]).unwrap();
        assert_eq!(copy.payload(), &payload);
        assert_eq!(copy.tcp().unwrap().header_len, 52);
        // Опция 19/18 с подписью идёт после исходных опций, затем два нулевых байта
        // до границы слова — так выравнивает оригинал.
        assert_eq!(&out[52..54], &[19, 18]);
        assert_eq!(&out[54..70], &[0xAB; 16]);
        assert_eq!(&out[70..72], &[0, 0]);
        // Смещение данных в TCP — в байте 32: 13 слов по 4 байта.
        assert_eq!(out[32] >> 4, 13);
        assert_eq!(u16::from_be_bytes([out[2], out[3]]) as usize, result.len);
        assert_eq!(
            result.checksums,
            Checksums {
                ip: Some(true),
                tcp: Some(true),
                udp: None
            }
        );
        // Без опции заголовок прежний, подпись не влияет на UDP-заголовок.
        let unchanged = rewrite(&pkt, &mut out, Rewrite::default()).unwrap();
        assert_eq!(unchanged.len, bytes.len());
        let udp = testutil::udp_ipv4([1, 1, 1, 1], [2, 2, 2, 2], 1, 443, &payload);
        let udp = Packet::parse(&udp).unwrap();
        let result = rewrite(&udp, &mut out, rewrite_with).unwrap();
        assert_eq!(result.len, udp.buf.len());
    }

    fn at(bytes: &[u8], part: &[u8]) -> usize {
        part.as_ptr() as usize - bytes.as_ptr() as usize
    }

    #[test]
    fn markers_resolve_against_the_request() {
        let hello = testutil::client_hello("www.networksolutions.com", 600);
        // Данные расширения SNI — начало списка имён.
        let (ext, host) = tls::client_hello_sni_at(&hello).unwrap();
        assert_eq!(host, b"www.networksolutions.com");
        assert_eq!(&hello[ext..ext + 2], &(host.len() as u16 + 3).to_be_bytes());
        let host_at = at(&hello, host);
        let marker = |marker, offset| SplitPos {
            marker: Some(marker),
            offset,
        };
        // sld — «networksolutions» (16 букв) на 4 байта правее начала имени.
        assert_eq!(
            resolve_marker(&hello, L7::Tls, marker(Marker::SniExt, 0)),
            Some(ext)
        );
        assert_eq!(
            resolve_marker(&hello, L7::Tls, marker(Marker::SniExt, 1)),
            Some(ext + 1)
        );
        assert_eq!(
            resolve_marker(&hello, L7::Tls, marker(Marker::Host, 0)),
            Some(host_at)
        );
        assert_eq!(
            resolve_marker(&hello, L7::Tls, marker(Marker::EndHost, 0)),
            Some(host_at + 24)
        );
        assert_eq!(
            resolve_marker(&hello, L7::Tls, marker(Marker::EndHost, -2)),
            Some(host_at + 22)
        );
        assert_eq!(
            resolve_marker(&hello, L7::Tls, marker(Marker::Sld, 0)),
            Some(host_at + 4)
        );
        assert_eq!(
            resolve_marker(&hello, L7::Tls, marker(Marker::EndSld, 0)),
            Some(host_at + 20)
        );
        assert_eq!(
            resolve_marker(&hello, L7::Tls, marker(Marker::MidSld, 0)),
            Some(host_at + 12)
        );
        // Маркер другого протокола неприменим; позиция в ноль и за края не годится.
        assert_eq!(
            resolve_marker(&hello, L7::Tls, marker(Marker::Method, 0)),
            None
        );
        assert_eq!(
            resolve_marker(&hello, L7::Unknown, marker(Marker::Host, 0)),
            None
        );
        assert_eq!(
            resolve_marker(&hello, L7::Tls, marker(Marker::EndHost, 100)),
            Some(host_at + 124)
        );
        assert_eq!(
            resolve_marker(&hello, L7::Tls, marker(Marker::EndHost, 10_000)),
            None
        );
        assert_eq!(
            resolve_marker(&hello, L7::Tls, marker(Marker::Host, -(host_at as i32))),
            None
        );
        // Имени нет — маркеры имени не применяются.
        let bare = testutil::client_hello("", 600);
        assert_eq!(
            resolve_marker(&bare, L7::Tls, marker(Marker::Host, 0)),
            None
        );
        // Числовая позиция — после N байт запроса; ноль и край не годятся.
        assert_eq!(resolve_marker(&hello, L7::Tls, SplitPos::after(1)), Some(1));
        assert_eq!(resolve_marker(&hello, L7::Tls, SplitPos::after(0)), None);
        assert_eq!(
            resolve_marker(&hello, L7::Tls, SplitPos::after(hello.len())),
            None
        );
        assert_eq!(
            resolve_marker(&hello, L7::Tls, SplitPos::after(hello.len() - 1)),
            Some(hello.len() - 1)
        );

        // HTTP: значение Host целиком, метод — с ведущими переводами строки.
        let req = testutil::http_request("www.networksolutions.com");
        let (req_host, req_len) = http::request_host_at(&req).unwrap();
        assert_eq!(
            &req[req_host..req_host + req_len],
            b"www.networksolutions.com"
        );
        assert_eq!(
            resolve_marker(&req, L7::Http, marker(Marker::Host, 0)),
            Some(req_host)
        );
        assert_eq!(
            resolve_marker(&req, L7::Http, marker(Marker::MidSld, 0)),
            Some(req_host + 12)
        );
        assert_eq!(
            resolve_marker(&req, L7::Http, marker(Marker::Method, 0)),
            None
        );
        assert_eq!(
            resolve_marker(&req, L7::Http, marker(Marker::Method, 4)),
            Some(4)
        );
        assert_eq!(
            resolve_marker(&req, L7::Http, marker(Marker::SniExt, 0)),
            None
        );
        assert_eq!(http::method_offset(&req), Some(0));
        // Имя без точки: домена второго уровня нет, маркеры домена не применяются.
        let local = testutil::http_request("localhost");
        let (at_local, _) = http::request_host_at(&local).unwrap();
        assert_eq!(
            resolve_marker(&local, L7::Http, marker(Marker::MidSld, 0)),
            None
        );
        assert_eq!(
            resolve_marker(&local, L7::Http, marker(Marker::EndHost, 0)),
            Some(at_local + 9)
        );
        // request_host по-прежнему без порта.
        let ported = testutil::http_request("example.com:8080");
        assert_eq!(http::request_host(&ported), Some(&b"example.com"[..]));
        let (at_ported, len_ported) = http::request_host_at(&ported).unwrap();
        assert_eq!(
            &ported[at_ported..at_ported + len_ported],
            b"example.com:8080"
        );
    }

    #[test]
    fn multisplit_cuts_at_numbers_and_markers() {
        let hello = testutil::client_hello("www.youtube.com", 600);
        let (ext, host) = tls::client_hello_sni_at(&hello).unwrap();
        let host_at = at(&hello, host);
        assert!(ext < host_at, "расширение раньше имени внутри него");
        let cfg = args(|a| {
            a.positions = vec![
                SplitPos::after(1),
                SplitPos::at(Marker::Host),
                SplitPos::at(Marker::SniExt),
            ];
        });
        let mut parts = [Rewrite::default(); MAX_SPLIT_PARTS];
        // Позиции отсортированы: байт, до расширения, до имени, остаток.
        assert_eq!(
            multisplit(&hello, 1000, L7::Tls, &cfg, 40, None, &mut parts),
            Some(4)
        );
        assert_eq!(parts[0].payload.unwrap().len(), 1);
        assert_eq!(parts[1].payload.unwrap().len(), ext - 1);
        assert_eq!(parts[2].payload.unwrap().len(), host_at - ext);
        assert_eq!(parts[3].payload.unwrap(), &hello[host_at..]);
        assert_eq!(parts[2].seq, Some(1000 + ext as u32));
        // Не тот протокол — маркеры отброшены, осталась числовая позиция.
        assert_eq!(
            multisplit(&hello, 1000, L7::Unknown, &cfg, 40, None, &mut parts),
            Some(2)
        );
        // Маркер вне запроса и без числовых позиций — разрезать нечего.
        let stray = args(|a| a.positions = vec![SplitPos::at(Marker::Method)]);
        assert_eq!(
            multisplit(&hello, 1000, L7::Tls, &stray, 40, None, &mut parts),
            None
        );
        // Пустой запрос не режется.
        assert_eq!(
            multisplit(b"", 1000, L7::Tls, &cfg, 40, None, &mut parts),
            None
        );
        // Разрез собранного блока: номер первого сегмента — база номеров частей.
        let long = testutil::client_hello("www.youtube.com", 1900);
        assert_eq!(
            multisplit(&long, 5000, L7::Tls, &cfg, 52, Some(1460), &mut parts),
            Some(4)
        );
        let total: usize = parts[..4].iter().map(|p| p.payload.unwrap().len()).sum();
        assert_eq!(total, long.len());
        assert_eq!(parts[0].seq, Some(5000));
    }

    #[test]
    fn fakedsplit_interleaves_pattern_fakes_with_parts() {
        let mut pattern = vec![0u8; 64];
        fill_pattern(&mut pattern, &[0xAA, 0xBB]);
        assert_eq!(&pattern[..5], &[0xAA, 0xBB, 0xAA, 0xBB, 0xAA]);
        fill_pattern(&mut pattern, &[]);
        assert!(
            pattern.iter().all(|&byte| byte == 0),
            "пустой шаблон даёт нули"
        );

        // Разрез в позиции 10, повторы 6: фейк, часть, снова фейк — для обеих частей.
        {
            let mut segments = [Segment::default(); FAKEDSPLIT_SEGMENTS];
            let payload: Vec<u8> = (0..40u8).collect();
            let mut pattern = vec![0u8; payload.len()];
            fill_pattern(&mut pattern, &[0xAA, 0xBB]);
            let cfg = action(ActionKind::Fakedsplit, |a| {
                a.standard.repeats = 6;
                a.args.positions = vec![SplitPos::after(10)];
            });
            assert_eq!(
                fakedsplit(
                    &payload,
                    700,
                    L7::Unknown,
                    &cfg,
                    &pattern,
                    40,
                    None,
                    &mut segments
                ),
                Some(6)
            );
            let (first, part, again) = (&segments[0], &segments[1], &segments[2]);
            // Фейк первой части — шаблон с её смещения и длины; повторён шесть раз.
            assert_eq!(first.rewrite.payload, Some(&pattern[..10]));
            assert_eq!(
                (first.repeats, first.fake, first.fooling),
                (6, true, Fooling::Full)
            );
            assert_eq!(part.rewrite.payload, Some(&payload[..10]));
            assert_eq!(
                (part.repeats, part.fake, part.fooling),
                (1, false, Fooling::TsUpOnly)
            );
            assert_eq!(again.rewrite, first.rewrite);
            assert_eq!(segments[3].rewrite.payload, Some(&pattern[10..]));
            assert_eq!(segments[4].rewrite.payload, Some(&payload[10..]));
            assert_eq!(segments[5].rewrite.payload, Some(&pattern[10..]));
            assert_eq!(
                (first.rewrite.seq, part.rewrite.seq),
                (Some(700), Some(700))
            );
            assert_eq!(
                (segments[3].rewrite.seq, segments[4].rewrite.seq),
                (Some(710), Some(710))
            );
            assert_eq!(segments[3].repeats, 6);
        }

        // nofake4 снимает последний фейк — как в профиле Youtube стратегии ALT.
        {
            let mut segments = [Segment::default(); FAKEDSPLIT_SEGMENTS];
            let payload: Vec<u8> = (0..40u8).collect();
            let pattern = vec![0u8; payload.len()];
            let cfg = action(ActionKind::Fakedsplit, |a| {
                a.standard.repeats = 6;
                a.args.positions = vec![
                    SplitPos::after(1),
                    SplitPos {
                        marker: Some(Marker::Sld),
                        offset: 2,
                    },
                ];
                a.args.nofake = [false, false, false, true];
            });
            assert_eq!(
                fakedsplit(
                    &payload,
                    700,
                    L7::Tls,
                    &cfg,
                    &pattern,
                    40,
                    None,
                    &mut segments
                ),
                Some(5)
            );
            // Берётся первый маркер списка: разрез после первого байта.
            assert_eq!(segments[1].rewrite.payload.unwrap().len(), 1);
            assert_eq!(segments[4].rewrite.payload, Some(&payload[1..]));
            // Первый маркер не нашёлся — разреза нет: у оригинала `resolve_pos`
            // читает одно место, а не список, и не подставляет следующее.
            let cfg = action(ActionKind::Fakedsplit, |a| {
                a.args.positions = vec![SplitPos::at(Marker::Sld), SplitPos::after(10)];
            });
            assert!(
                fakedsplit(
                    &payload,
                    700,
                    L7::Unknown,
                    &cfg,
                    &pattern,
                    40,
                    None,
                    &mut segments
                )
                .is_none()
            );
        }

        // Без позиций — после второго байта; запрос короче не режется вовсе —
        // «cannot resolve pos» у оригинала: ни фейков, ни разреза.
        {
            let mut segments = [Segment::default(); FAKEDSPLIT_SEGMENTS];
            let cfg = Action::new(ActionKind::Fakedsplit);
            let three = [0x16u8, 0x03, 0x01];
            assert_eq!(
                fakedsplit(
                    &three,
                    700,
                    L7::Unknown,
                    &cfg,
                    &[0, 0, 0],
                    40,
                    None,
                    &mut segments
                ),
                Some(6)
            );
            assert_eq!(segments[1].rewrite.payload.unwrap().len(), 2);
            assert_eq!(segments[4].rewrite.payload.unwrap().len(), 1);
            let single = [0x16u8];
            assert!(
                fakedsplit(
                    &single,
                    700,
                    L7::Unknown,
                    &cfg,
                    &[0x55],
                    40,
                    None,
                    &mut segments
                )
                .is_none()
            );
            let two = [0x16u8, 0x03];
            assert!(
                fakedsplit(
                    &two,
                    700,
                    L7::Unknown,
                    &cfg,
                    &[0x55, 0x56],
                    40,
                    None,
                    &mut segments
                )
                .is_none()
            );
            // Шаблон другого размера — не режется; длинный запрос режется как любой другой.
            assert!(
                fakedsplit(
                    &single,
                    700,
                    L7::Unknown,
                    &cfg,
                    &[0x55, 0x56],
                    40,
                    None,
                    &mut segments
                )
                .is_none()
            );
            assert!(
                fakedsplit(&[], 700, L7::Unknown, &cfg, &[], 40, None, &mut segments).is_none()
            );
            let big = vec![0u8; MAX_FAKE_LEN + 1];
            let mut big_pattern = vec![0u8; big.len()];
            fill_pattern(&mut big_pattern, &[0xAA, 0xBB]);
            assert_eq!(
                fakedsplit(
                    &big,
                    700,
                    L7::Unknown,
                    &cfg,
                    &big_pattern,
                    40,
                    Some(536),
                    &mut segments
                ),
                Some(6)
            );
            assert_eq!(segments[1].rewrite.payload.unwrap().len(), 2);
            assert_eq!(segments[4].rewrite.payload.unwrap().len(), big.len() - 2);
            assert_eq!(segments[5].rewrite.payload, Some(&big_pattern[2..]));
        }
    }

    #[test]
    fn fast_open_is_recognized_in_the_options() {
        let syn = |options: &[u8]| {
            let mut bytes =
                testutil::tcp_ipv4_flags([10, 0, 0, 2], [1, 2, 3, 4], 51_000, 443, 7, 0, 0x02, &[]);
            bytes.splice(40..40, options.iter().copied());
            let total = u16::from_be_bytes([bytes[2], bytes[3]]) + options.len() as u16;
            bytes[2..4].copy_from_slice(&total.to_be_bytes());
            bytes[32] = (((20 + options.len()) / 4) as u8) << 4;
            testutil::fix_checksums(&mut bytes);
            bytes
        };
        assert!(!has_fastopen(&Packet::parse(&packet(&[])).unwrap()));
        assert!(!has_fastopen(
            &Packet::parse(&syn(&[2, 4, 0x05, 0xB4, 1, 1, 1, 1])).unwrap()
        ));
        assert!(!has_fastopen(
            &Packet::parse(&syn(&[254, 6, 0, 1, 2, 3, 1, 1])).unwrap()
        ));
        // Новая опция (вид 34) и старая (вид 254 с сигнатурой F9 89).
        assert!(has_fastopen(
            &Packet::parse(&syn(&[2, 4, 0x05, 0xB4, 34, 4, 0, 0, 1, 1])).unwrap()
        ));
        assert!(has_fastopen(
            &Packet::parse(&syn(&[254, 4, 0xF9, 0x89, 1, 1, 1, 1])).unwrap()
        ));
    }

    #[test]
    fn fake_host_follows_the_template_or_is_random() {
        let mut rng = Rng::new(42);
        let mut out = [0u8; 64];
        // Длиннее шаблона: случайные знаки, точка, шаблон.
        let forged = fake_host(
            b"www.networksolutions.com",
            Some(b"google.com"),
            &mut rng,
            &mut out,
        )
        .unwrap();
        assert_eq!(forged.len(), 24);
        assert_eq!(&forged[13..], b".google.com");
        assert!(forged[..13].iter().all(|byte| byte.is_ascii_alphanumeric()));
        assert!(forged[0].is_ascii_lowercase());
        // На один длиннее — пустой поддомен, как в снимке ALT13: «.www.google.com».
        assert_eq!(
            fake_host(
                b"www.youtube.com",
                Some(b"www.google.com"),
                &mut rng,
                &mut out
            )
            .unwrap(),
            b".www.google.com"
        );
        // Не длиннее шаблона — конец шаблона.
        assert_eq!(
            fake_host(b"habr.com", Some(b"google.com"), &mut rng, &mut out).unwrap(),
            b"ogle.com"
        );
        assert_eq!(
            fake_host(b"google.com", Some(b"google.com"), &mut rng, &mut out).unwrap(),
            b"google.com"
        );
        // На четыре длиннее — три знака перед точкой.
        let forged = fake_host(b"www.google.com", Some(b"google.com"), &mut rng, &mut out).unwrap();
        assert_eq!(&forged[3..], b".google.com");
        assert!(forged[..3].iter().all(|byte| byte.is_ascii_alphanumeric()));
        // Без шаблона имя случайное, с точкой и известным TLD в конце.
        let forged = fake_host(b"www.youtube.com", None, &mut rng, &mut out).unwrap();
        assert_eq!(forged.len(), 15);
        assert_eq!(forged[11], b'.');
        assert!(TLD.iter().any(|tld| tld.as_bytes() == &forged[12..]));
        assert!(forged[..11].iter().all(|byte| byte.is_ascii_alphanumeric()));
        assert!(forged[0].is_ascii_lowercase());
        // Короткое имя — без TLD.
        let forged = fake_host(b"ya.ru", None, &mut rng, &mut out).unwrap();
        assert_eq!(forged.len(), 5);
        assert!(forged.iter().all(|byte| byte.is_ascii_alphanumeric()));
        // Буфер короче имени — ничего.
        let mut short = [0u8; 3];
        assert!(fake_host(b"ya.ru", None, &mut rng, &mut short).is_none());
    }

    #[test]
    fn hostfakesplit_surrounds_the_host_with_a_forged_name() {
        let hello = testutil::client_hello("www.youtube.com", 600);
        let (at, len) = host_span(&hello, L7::Tls).unwrap();
        assert_eq!(&hello[at..at + len], b"www.youtube.com");
        let cfg = action(ActionKind::Hostfakesplit, |a| a.standard.repeats = 4);
        let mut segments = [Segment::default(); HOSTFAKESPLIT_SEGMENTS];
        // Чужое имя другой длины не годится; неизвестному протоколу имени нет.
        assert!(hostfakesplit(&hello, 1, L7::Tls, &cfg, b"short", &mut segments).is_none());
        assert!(
            hostfakesplit(
                &hello,
                1,
                L7::Unknown,
                &cfg,
                b"h8xmdba4tv7a.ya",
                &mut segments
            )
            .is_none()
        );
        let forged = b"h8xmdba4tv7a.ya";
        assert_eq!(
            hostfakesplit(&hello, 1000, L7::Tls, &cfg, forged, &mut segments),
            Some(5)
        );
        // Начало, фейк имени ×4, настоящее имя, снова фейк ×4, хвост.
        assert_eq!(segments[0].rewrite.payload, Some(&hello[..at]));
        assert_eq!(
            (segments[0].repeats, segments[0].fake, segments[0].fooling),
            (1, false, Fooling::TsUpOnly)
        );
        assert_eq!(segments[1].rewrite.payload, Some(&forged[..]));
        assert_eq!(
            (segments[1].repeats, segments[1].fake, segments[1].fooling),
            (4, true, Fooling::Full)
        );
        assert_eq!(segments[2].rewrite.payload, Some(&hello[at..at + len]));
        assert_eq!((segments[2].repeats, segments[2].fake), (1, false));
        assert_eq!(segments[3].rewrite, segments[1].rewrite);
        assert_eq!(segments[4].rewrite.payload, Some(&hello[at + len..]));
        assert_eq!(
            (segments[0].rewrite.seq, segments[1].rewrite.seq),
            (Some(1000), Some(1000 + at as u32))
        );
        assert_eq!(
            (segments[2].rewrite.seq, segments[4].rewrite.seq),
            (Some(1000 + at as u32), Some(1000 + (at + len) as u32))
        );

        // midhost=midsld-1 — как в профиле Youtube стратегии ALT13: «www.yo», «utube.com».
        let mid = action(ActionKind::Hostfakesplit, |a| {
            a.standard.repeats = 4;
            a.args.midhost = Some(SplitPos {
                marker: Some(Marker::MidSld),
                offset: -1,
            });
        });
        assert_eq!(
            hostfakesplit(&hello, 1000, L7::Tls, &mid, forged, &mut segments),
            Some(6)
        );
        assert_eq!(segments[2].rewrite.payload.unwrap(), b"www.yo");
        assert_eq!(segments[3].rewrite.payload.unwrap(), b"utube.com");
        assert_eq!(segments[2].rewrite.seq, Some(1000 + at as u32));
        assert_eq!(segments[3].rewrite.seq, Some(1000 + at as u32 + 6));
        assert_eq!(segments[4].rewrite.seq, Some(1000 + at as u32));
        assert_eq!(segments[5].rewrite.payload, Some(&hello[at + len..]));
        // midhost вне имени не действует: имя уходит одним сегментом.
        let outside = action(ActionKind::Hostfakesplit, |a| {
            a.args.midhost = Some(SplitPos::at(Marker::EndHost));
        });
        assert_eq!(
            hostfakesplit(&hello, 1000, L7::Tls, &outside, forged, &mut segments),
            Some(5)
        );
        let unresolved = action(ActionKind::Hostfakesplit, |a| {
            a.args.midhost = Some(SplitPos::at(Marker::Method));
        });
        assert_eq!(
            hostfakesplit(&hello, 1000, L7::Tls, &unresolved, forged, &mut segments),
            Some(5)
        );
        // nofake1 и nofake2 снимают фейки имени.
        let bare = action(ActionKind::Hostfakesplit, |a| {
            a.args.nofake = [true, true, false, false];
        });
        assert_eq!(
            hostfakesplit(&hello, 1000, L7::Tls, &bare, forged, &mut segments),
            Some(3)
        );
        assert!(segments[..3].iter().all(|segment| !segment.fake));
        // Имя в HTTP находится так же.
        let req = testutil::http_request("www.youtube.com");
        let (at, len) = host_span(&req, L7::Http).unwrap();
        assert_eq!(&req[at..at + len], b"www.youtube.com");
        assert_eq!(
            hostfakesplit(&req, 1000, L7::Http, &cfg, forged, &mut segments),
            Some(5)
        );
        // Имени нет — имени нет.
        assert!(host_span(&[0x16, 0x03, 0x01], L7::Tls).is_none());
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

    /// Initial первой версии с DCID `dcid` байт и SCID `scid` байт; за
    /// заголовком — 20 байт номера пакета и тега `0x77`.
    fn quic_initial(dcid: usize, scid: usize, version: [u8; 4]) -> Vec<u8> {
        let mut datagram = vec![0xc3];
        datagram.extend(version);
        datagram.push(dcid as u8);
        datagram.extend(std::iter::repeat_n(0x11, dcid));
        datagram.push(scid as u8);
        datagram.extend(std::iter::repeat_n(0x22, scid));
        datagram.extend([0x77; 20]);
        datagram
    }

    #[test]
    fn quic_upgrade_rewrites_the_initial_header_of_version_1() {
        // Как в захвате оригинала: за фейком уходит Initial второй версии с
        // идентификаторами запроса, остальное — нули.
        let datagram = quic_initial(8, 4, [0, 0, 0, 1]);
        let mut out = [0xEE; QUIC_UPGRADE_LEN + 100];
        let got = quic_upgrade(&datagram, &mut out).unwrap();
        assert_eq!(got.len(), QUIC_UPGRADE_LEN);
        assert_eq!(
            &got[..19],
            &[
                0xd0, 0x6b, 0x33, 0x43, 0xcf, 8, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 4,
                0x22, 0x22, 0x22, 0x22
            ]
        );
        assert!(got[19..].iter().all(|&byte| byte == 0));
        // Номер пакета и тег запроса не переходят.
        assert!(!got.contains(&0x77));
        assert_eq!(out[QUIC_UPGRADE_LEN], 0xEE, "за нагрузкой буфер не тронут");
        // Максимальные идентификаторы.
        let datagram = quic_initial(20, 20, [0, 0, 0, 1]);
        let got = quic_upgrade(&datagram, &mut out).unwrap();
        assert_eq!(&got[..7], &[0xd0, 0x6b, 0x33, 0x43, 0xcf, 20, 0x11]);
        assert_eq!(got[26], 20, "длина SCID стоит за DCID");
        assert!(got[27..47].iter().all(|&byte| byte == 0x22));
        assert!(got[47..].iter().all(|&byte| byte == 0));
    }

    #[test]
    fn quic_upgrade_leaves_other_datagrams_alone() {
        let mut out = [0u8; QUIC_UPGRADE_LEN];
        // Уже второй версии — не первая.
        assert!(quic_upgrade(&quic_initial(8, 4, [0x6b, 0x33, 0x43, 0xcf]), &mut out).is_none());
        // Длина DCID вне 8..20.
        assert!(quic_upgrade(&quic_initial(7, 4, [0, 0, 0, 1]), &mut out).is_none());
        assert!(quic_upgrade(&quic_initial(21, 4, [0, 0, 0, 1]), &mut out).is_none());
        // Длина SCID больше 20, не помещается в датаграмме, заголовок обрезан.
        assert!(quic_upgrade(&quic_initial(8, 21, [0, 0, 0, 1]), &mut out).is_none());
        let datagram = quic_initial(20, 0, [0, 0, 0, 1]);
        assert!(quic_upgrade(&datagram[..26], &mut out).is_none());
        assert!(quic_upgrade(&datagram[..27], &mut out).is_some());
        // Короткая датаграмма и буфер меньше 1200 байт.
        assert!(quic_upgrade(&[0xc3, 0, 0, 0, 1, 8], &mut out).is_none());
        assert!(quic_upgrade(&quic_initial(8, 4, [0, 0, 0, 1]), &mut out[..1199]).is_none());
    }

    #[test]
    fn udplen_grows_the_datagram_with_the_pattern() {
        // Как в профиле Domain Quic стратегии ALT4: 1200 байт, +32, без узора.
        let datagram = vec![0xA5; 1200];
        let mut out = [0xEE; 1300];
        let got = udplen(&datagram, 32, 1200, 1300, &[], &mut out).unwrap();
        assert_eq!(got.len(), 1232);
        assert_eq!(&got[..1200], datagram.as_slice());
        assert!(got[1200..].iter().all(|&byte| byte == 0));
        // То же в FAKE TLS AUTO: узор `zero4`.
        let got = udplen(&datagram, 32, 1200, 1300, &[0; 4], &mut out).unwrap();
        assert_eq!(got.len(), 1232);
        // Узор идёт по кругу с первого байта; за нагрузкой буфер не тронут.
        let mut out = [0xEE; 1300];
        let got = udplen(&datagram, 7, 0, 0, b"abcd", &mut out).unwrap();
        assert_eq!(&got[1200..], b"abcdabc");
        assert_eq!(out[1207], 0xEE);
    }

    #[test]
    fn udplen_shrinks_or_leaves_the_datagram_alone() {
        let datagram = vec![0xA5; 1200];
        let mut out = [0xEE; 1300];
        let got = udplen(&datagram, -32, 1200, 1300, b"abcd", &mut out).unwrap();
        assert_eq!(got, &datagram[..1168]);
        // Длина вне пределов — датаграмма не меняется.
        assert!(udplen(&datagram[..1199], 32, 1200, 1300, &[], &mut out).is_none());
        assert!(udplen(&datagram, 32, 0, 1199, &[], &mut out).is_none());
        assert!(udplen(&datagram[..300], 32, 1200, 1300, &[], &mut out).is_none());
        // Нулевое приращение и укорочение до нуля оригинал не делает.
        assert!(udplen(&datagram, 0, 0, 0, &[], &mut out).is_none());
        assert!(udplen(&datagram, -1200, 0, 0, &[], &mut out).is_none());
        assert!(udplen(&datagram, -1199, 0, 0, &[], &mut out).unwrap().len() == 1);
        // Без приращения в аргументах — умолчание zapret2: +2.
        let args = Args {
            increment: 2,
            ..Args::default()
        };
        let got = udplen(
            b"1234",
            args.increment,
            args.min,
            args.max,
            &args.pattern,
            &mut out,
        )
        .unwrap();
        assert_eq!(got, b"1234\0\0");
    }
}
