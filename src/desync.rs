//! Воздействия: фейки и разрез TCP (`multisplit`, `multidisorder`, `fakedsplit`)
//! с перекрытием номера последовательности.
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
//! * `multidisorder` отправляет те же части с последней; `fakedsplit` окружает
//!   каждую часть фейками из шаблона — с её смещением внутри шаблона и её длиной;
//! * позиции разреза задаются числом или [`Marker`] — логическим местом в запросе
//!   (`midsld`, `sniext+1`), которое [`resolve_marker`] превращает в смещение;
//! * у сгенерированных пакетов `ip_id` назначается по выбранному режиму, а сам
//!   запрос затем уходит без изменений.

use crate::config::{DesyncConfig, MAX_FAKE_LEN, Marker, SplitPos};
use crate::flow::L7;
use crate::packet::checksum;
use crate::packet::{L4, Packet, TCP_PSH, http, tls};
use crate::rng::Rng;

/// Больше частей разреза не заводим: по одной на позицию плюс остаток.
pub const MAX_SPLIT_PARTS: usize = 9;

/// На сколько растёт TCP-заголовок с опцией MD5 signature: 18 байтов опции и
/// два NOP до границы слова.
pub const MD5SIG_ROOM: usize = 20;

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

/// Значение TSval TCP-таймстампа пакета, если опция есть.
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
    /// Новый идентификатор IPv4; для IPv6 игнорируется.
    pub ip_id: Option<u16>,
    /// Добавить в TCP-заголовок опцию MD5 signature (вид 19, длина 18) с этой
    /// подписью: заголовок растёт на 18 байтов и выравнивание NOP.
    pub md5sig: Option<[u8; 16]>,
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
    if let Some(digest) = md5sig {
        // Опция ставится после имеющихся опций, до границы 32-битных слов — NOP.
        let at = pkt.payload;
        out[at] = 19;
        out[at + 1] = 18;
        out[at + 2..at + 18].copy_from_slice(&digest);
        out[at + 18..header_len].fill(1);
        // Опции всегда кратны четырём, поэтому с опцией в 18 байтов и двумя NOP заголовок растёт на 20.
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
/// Опцию MD5 signature ставит воркер: подпись случайная.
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
    let origin = pkt.tcp().map_or(0, |tcp| tcp.seq);
    let mut seq = (cfg.fake_seq_offset != 0).then(|| origin.wrapping_add(cfg.fake_seq_offset));
    if cfg.fooling_badseq {
        // Номер последовательности и подтверждение уходят за пределы окна TCP.
        seq = Some(
            seq.unwrap_or(origin)
                .wrapping_add(cfg.badseq_increment as u32),
        );
    }
    let ack = cfg.fooling_badseq.then(|| {
        pkt.tcp()
            .map_or(0, |tcp| tcp.ack.wrapping_add(cfg.badack_increment as u32))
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
        ack,
        psh: None,
        tsval,
        ip_id,
        md5sig: None,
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

/// Смещение маркера в нагрузке запроса вида `kind`.
///
/// `None` — маркер к этому запросу неприменим (не тот протокол, имени хоста
/// нет) или вышел за пределы нагрузки. Так считает zapret: маркеры имени хоста
/// работают в HTTP и TLS, `sniext` — только в TLS, `method` — только в HTTP.
pub fn resolve_marker(payload: &[u8], kind: L7, pos: SplitPos) -> Option<usize> {
    // Нулевая и лежащие за нагрузкой позиции не годятся.
    let inside = |at: usize| (0 < at && at < payload.len()).then_some(at);
    // Начало имени хоста и его длина.
    let host = || -> Option<(usize, usize)> {
        match kind {
            L7::Http => http::request_host_at(payload),
            // Имени нет — маркеры имени неприменимы, даже если расширение на месте.
            L7::Tls => tls::client_hello_sni_at(payload)
                .filter(|(_, host)| !host.is_empty())
                .map(|(_, host)| {
                    (
                        host.as_ptr() as usize - payload.as_ptr() as usize,
                        host.len(),
                    )
                }),
            _ => None,
        }
    };
    match pos.marker {
        Marker::Method if kind == L7::Http => http::method_offset(payload)?
            .checked_add_signed(pos.offset as isize)
            .and_then(inside),
        Marker::SniExt if kind == L7::Tls => tls::client_hello_sni_at(payload)?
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
                    let (start, len) = second_level(&payload[at..at + len])?;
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

/// Разрезает нагрузку TCP-сегмента на части и складывает их в `out`.
///
/// Позиции — числовые и найденные в запросе маркеры; сортируются, повторы и
/// позиции за пределами нагрузки отбрасываются.
///
/// Первая часть получает перекрытие: перед ней пишутся байты шаблона, а номер
/// последовательности сдвигается назад на длину перекрытия. Когда MSS потока
/// известен, перекрытие сохраняется всегда: часть длиннее MSS уйдёт сегментами
/// ([`segment`]), как её разбил бы стек. Без MSS негабаритную часть нечем
/// разрезать, и перекрытие отменяется, если первая часть вместе с ним не
/// влезает в MTU, — так же делает zapret под Linux; в `winws` отмены нет.
///
/// Возвращает число частей; `None` — разрезать нечего.
pub fn multisplit<'a>(
    pkt: &Packet<'a>,
    cfg: &'a DesyncConfig,
    kind: L7,
    mss: Option<u16>,
    out: &mut [Rewrite<'a>; MAX_SPLIT_PARTS],
) -> Option<usize> {
    let payload = pkt.payload();
    let mut positions: [usize; MAX_SPLIT_PARTS - 1] = [0; MAX_SPLIT_PARTS - 1];
    let mut count = 0;
    for pos in cfg.split_positions.iter().copied().map(Some).chain(
        cfg.split_markers
            .iter()
            .map(|&pos| resolve_marker(payload, kind, pos)),
    ) {
        let Some(pos) = pos.filter(|&pos| 0 < pos && pos < payload.len()) else {
            continue;
        };
        if positions[..count].contains(&pos) {
            continue;
        }
        positions[count] = pos;
        count += 1;
    }
    positions[..count].sort_unstable();
    split_at(pkt, cfg, mss, &positions[..count], out)
}

/// Разрезает нагрузку в заданных позициях — общий случай для [`multisplit`] и
/// [`fakedsplit`]. Число частей или `None`, если позиций нет.
fn split_at<'a>(
    pkt: &Packet<'a>,
    cfg: &'a DesyncConfig,
    mss: Option<u16>,
    positions: &[usize],
    out: &mut [Rewrite<'a>; MAX_SPLIT_PARTS],
) -> Option<usize> {
    let tcp = pkt.tcp()?;
    let payload = pkt.payload();
    let first_pos = *positions.first()?;

    // Без MSS потока негабаритную часть нечем разрезать — перекрытие отменяется, если
    // первая часть вместе с ним не влезает в MTU. С MSS часть уйдёт сегментами по [`segment`].
    let overlap = match mss {
        Some(_) => cfg.split_overlap.len(),
        None if pkt.payload + cfg.split_overlap.len() + first_pos <= cfg.mtu => {
            cfg.split_overlap.len()
        }
        None => 0,
    };

    let mut start = 0usize;
    for (index, part) in out.iter_mut().enumerate().take(positions.len() + 1) {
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
    Some(positions.len() + 1)
}

/// Больше элементов в серии `fakedsplit`: фейк, оригинал и снова фейк на каждую из двух частей.
pub const FAKEDSPLIT_SEGMENTS: usize = 6;

/// Один элемент серии воздействия: изменение пакета и сколько раз его отправить.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Segment<'a> {
    pub rewrite: Rewrite<'a>,
    /// Число отправок; повторы уходят одними и теми же байтами.
    pub repeats: u8,
    /// Это фейк: считается счётчиком фейков.
    pub fake: bool,
}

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

/// Позиция разреза для [`fakedsplit`]: первый подошедший маркер, иначе первая
/// подошедшая числовая позиция, иначе — весь запрос. Так ищет zapret.
fn fakedsplit_position(payload: &[u8], kind: L7, cfg: &DesyncConfig) -> usize {
    let fits = |pos: usize| 0 < pos && pos < payload.len();
    cfg.split_markers
        .iter()
        .filter_map(|&pos| resolve_marker(payload, kind, pos))
        .find(|pos| fits(*pos))
        .or_else(|| cfg.split_positions.iter().copied().find(|pos| fits(*pos)))
        .unwrap_or(1)
}

/// Режим `fakedsplit`: разрез в одной позиции, а вокруг каждой части — фейки
/// из шаблона той же длины и с тем же смещением внутри шаблона. Серия для
/// разреза в позиции `p`: фейк первой части ×`repeats`, первая часть, снова
/// фейк, затем так же вторая часть. Фейки несут дурение профиля, части — нет.
///
/// `pattern` — шаблон, развёрнутый на длину нагрузки ([`fill_pattern`]).
/// Запрос длиннее [`MAX_FAKE_LEN`] не режется — как в zapret.
///
/// Возвращает число элементов; `None` — запрос пуст или не тот размер шаблона.
pub fn fakedsplit<'a>(
    pkt: &Packet<'a>,
    cfg: &'a DesyncConfig,
    kind: L7,
    mss: Option<u16>,
    pattern: &'a [u8],
    out: &mut [Segment<'a>; FAKEDSPLIT_SEGMENTS],
) -> Option<usize> {
    let payload = pkt.payload();
    pkt.tcp()?;
    if payload.is_empty() || payload.len() > MAX_FAKE_LEN || pattern.len() != payload.len() {
        return None;
    }
    let at = fakedsplit_position(payload, kind, cfg);
    let mut parts = [Rewrite::default(); MAX_SPLIT_PARTS];
    // Целиком, без разреза: один запрос.
    let count = if at >= payload.len() {
        parts[0] = Rewrite {
            payload: Some(payload),
            ..Rewrite::default()
        };
        1
    } else {
        split_at(pkt, cfg, mss, &[at], &mut parts)?
    };
    let origin = pkt.tcp().map_or(0, |tcp| tcp.seq);
    let mut written = 0;
    let mut put = |rewrite: Rewrite<'a>, repeats: u8, fake: bool| {
        out[written] = Segment {
            rewrite,
            repeats,
            fake,
        };
        written += 1;
    };
    for (index, part) in parts[..count].iter().enumerate() {
        // Смещение части в запросе: у первой — ноль, у второй — позиция разреза.
        let from = if index == 0 { 0 } else { at };
        let len = part.payload.unwrap_or(&[]).len();
        let fake = Rewrite {
            seq: Some(origin.wrapping_add(from as u32)),
            ..fake(pkt, cfg, Some(&pattern[from..from + len]), None)
        };
        put(fake, cfg.fake_repeats, true);
        put(*part, 1, false);
        put(fake, cfg.fake_repeats, true);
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
    b'a' + (rng.next_u64() % u64::from(b'z' - b'a')) as u8
}

fn alnum(rng: &mut Rng) -> u8 {
    let pick = rng.next_u64() % 36;
    if pick < 10 {
        b'0' + pick as u8
    } else {
        b'a' + (pick - 10) as u8
    }
}

/// Чужое имя хоста длиной с настоящее — для фейка `hostfakesplit`. Пишется в `out`
/// и возвращается срезом; `None` — настоящее имя пустое или буфер короток.
///
/// С шаблоном (`hostfakesplit-host`) справа стоит он: имя длиннее шаблона
/// дополняется слева случайными знаками через точку («www.networksolutions.com» →
/// «h8xmdba4tv7a.google.com»), не длиннее — берётся конец шаблона («habr.com» →
/// «gle.com»). Без шаблона имя случайное из `[a-z0-9]`, с точкой и известным TLD
/// в конце, если влезает. Так генерирует zapret.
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
        Some(template) => {
            // Случайные знаки, точка, шаблон.
            let random = len - template.len() - 1;
            out[random] = b'.';
            out[random + 1..].copy_from_slice(template);
            if random > 0 {
                out[0] = letter(rng);
            }
            for byte in &mut out[1..random.max(1)] {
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

/// Больше элементов в серии `hostfakesplit`: начало, фейк имени, настоящее имя,
/// фейк имени и хвост.
pub const HOSTFAKESPLIT_SEGMENTS: usize = 5;

/// Имя хоста в запросе: смещение и длина. `None` — имени нет.
pub fn host_span(payload: &[u8], kind: L7) -> Option<(usize, usize)> {
    let at = resolve_marker(payload, kind, SplitPos::at(Marker::Host))?;
    let end = resolve_marker(payload, kind, SplitPos::at(Marker::EndHost))?;
    Some((at, end - at))
}

/// Режим `hostfakesplit`: запрос режется на начало, имя хоста и хвост, а имя
/// уходит отдельным сегментом вперемешку с фейком чужого имени той же длины.
/// Серия: начало, фейк имени ×`repeats`, настоящее имя, снова фейк имени, хвост;
/// с `hfs_altorder` хвост уходит раньше настоящего имени и без второго фейка.
/// Фейки несут дурение профиля, части — нет.
///
/// `forged_host` — чужое имя длиной с настоящее ([`fake_host`]). `None` — имени
/// в запросе нет или чужое имя другой длины.
pub fn hostfakesplit<'a>(
    pkt: &Packet<'a>,
    cfg: &'a DesyncConfig,
    kind: L7,
    forged_host: &'a [u8],
    out: &mut [Segment<'a>; HOSTFAKESPLIT_SEGMENTS],
) -> Option<usize> {
    let payload = pkt.payload();
    let (at, len) = host_span(payload, kind)?;
    if forged_host.len() != len {
        return None;
    }
    let origin = pkt.tcp()?.seq;
    // Часть запроса: исходные заголовки, номер последовательности со сдвигом части.
    let original = |data: &'a [u8], offset: usize| Rewrite {
        payload: Some(data),
        seq: Some(origin.wrapping_add(offset as u32)),
        ..Rewrite::default()
    };
    let forged = Rewrite {
        seq: Some(origin.wrapping_add(at as u32)),
        ..fake(pkt, cfg, Some(forged_host), None)
    };
    let mut count = 0;
    let mut put = |rewrite: Rewrite<'a>, repeats: u8, is_fake: bool| {
        out[count] = Segment {
            rewrite,
            repeats,
            fake: is_fake,
        };
        count += 1;
    };
    put(original(&payload[..at], 0), 1, false);
    put(forged, cfg.fake_repeats, true);
    if cfg.hfs_altorder {
        put(original(&payload[at + len..], at + len), 1, false);
    }
    put(original(&payload[at..at + len], at), 1, false);
    if !cfg.hfs_altorder {
        put(forged, cfg.fake_repeats, true);
        put(original(&payload[at + len..], at + len), 1, false);
    }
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
        fn first<'a>(pkt: &Packet<'a>, cfg: &'a DesyncConfig, mss: Option<u16>) -> Rewrite<'a> {
            let mut parts = [Rewrite::default(); MAX_SPLIT_PARTS];
            assert_eq!(multisplit(pkt, cfg, L7::Unknown, mss, &mut parts), Some(2));
            parts[0]
        }
        let payload = [0x16u8; 200];
        let mut cfg = DesyncConfig {
            split: true,
            split_positions: vec![1],
            split_overlap: vec![0xAA; 681],
            mtu: 1500,
            ..DesyncConfig::default()
        };
        let bytes = packet(&payload);
        let pkt = Packet::parse(&bytes).unwrap();
        let seq = pkt.tcp().unwrap().seq;
        // MSS неизвестен: предел — MTU без заголовков; перекрытие влезает.
        assert_eq!(first(&pkt, &cfg, None).prefix.len(), 681);
        assert_eq!(first(&pkt, &cfg, None).seq, Some(seq.wrapping_sub(681)));
        // Не влезает в MTU — отменяется: негабаритную часть нечем разрезать.
        cfg.mtu = 600;
        let part = first(&pkt, &cfg, None);
        assert_eq!(part.prefix.len(), 0);
        assert_eq!(part.seq, Some(seq));
        assert_eq!(part.payload, Some(&payload[..1]));
        // MSS известен — перекрытие остаётся при любом размере: часть уйдёт сегментами.
        assert_eq!(first(&pkt, &cfg, Some(536)).prefix.len(), 681);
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
        let cfg = DesyncConfig {
            split: true,
            split_positions: vec![1],
            split_overlap: vec![0xAA; 681],
            mtu: 1500,
            ..DesyncConfig::default()
        };
        let bytes = packet(&payload);
        let pkt = Packet::parse(&bytes).unwrap();
        let seq = pkt.tcp().unwrap().seq;
        let mut parts = [Rewrite::default(); MAX_SPLIT_PARTS];
        assert_eq!(
            multisplit(&pkt, &cfg, L7::Unknown, Some(536), &mut parts),
            Some(2)
        );

        // Часть с перекрытием: 681 + 1 байт — два сегмента, как их разбил бы стек при MSS 536.
        let pieces: Vec<Rewrite<'_>> = segment(&parts[0], seq, 536).collect();
        assert_eq!(pieces.len(), 2);
        assert_eq!(pieces[0].prefix.len(), 536);
        assert_eq!(pieces[0].payload, Some(&[][..]));
        assert_eq!(pieces[1].prefix.len(), 145);
        assert_eq!(pieces[1].payload, Some(&payload[..1]));
        // Номера последовательности идут подряд от сдвинутого назад начала.
        assert_eq!(pieces[0].seq, Some(seq.wrapping_sub(681)));
        assert_eq!(pieces[1].seq, Some(seq.wrapping_sub(681 - 536)));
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
        let pieces: Vec<Rewrite<'_>> = segment(&parts[1], seq, 536).collect();
        assert_eq!(pieces.len(), 1);
        assert_eq!(pieces[0].payload, Some(&payload[1..]));
        assert_eq!(pieces[0].seq, Some(seq.wrapping_add(1)));

        // Фейк в 661 байт: два сегмента с исходного номера последовательности, прочее — как у фейка.
        let blob = [0xBBu8; 661];
        let fake = fake(&pkt, &cfg, Some(&blob), Some(7));
        let pieces: Vec<Rewrite<'_>> = segment(&fake, seq, 536).collect();
        assert_eq!(pieces.len(), 2);
        assert_eq!(pieces[0].payload, Some(&blob[..536]));
        assert_eq!(pieces[1].payload, Some(&blob[536..]));
        assert_eq!(
            (pieces[0].seq, pieces[1].seq),
            (Some(seq), Some(seq.wrapping_add(536)))
        );
        assert_eq!((pieces[0].ip_id, pieces[1].ttl), (Some(7), cfg.fake_ttl));
        // Всё влезает — один сегмент; исходная нагрузка не делится.
        assert_eq!(segment(&fake, seq, 1460).count(), 1);
        assert_eq!(segment(&Rewrite::default(), seq, 536).count(), 1);
    }

    #[test]
    fn badseq_shifts_sequence_and_acknowledgement_of_the_fake() {
        let payload = [0x16, 0x03, 0x01];
        let bytes = packet(&payload);
        let pkt = Packet::parse(&bytes).unwrap();
        let tcp = pkt.tcp().unwrap();
        let cfg = DesyncConfig {
            fooling_badseq: true,
            badseq_increment: 1000,
            badack_increment: -66_000,
            ..DesyncConfig::default()
        };
        let shifted = fake(&pkt, &cfg, Some(&payload), None);
        assert_eq!(shifted.seq, Some(tcp.seq.wrapping_add(1000)));
        assert_eq!(shifted.ack, Some(tcp.ack.wrapping_sub(66_000)));
        assert_eq!(shifted.md5sig, None, "подпись ставит воркер");
        // Без дурения номера исходные; сдвиг заданного смещения складывается со сдвигом badseq.
        let defaults = DesyncConfig::default();
        let plain = fake(&pkt, &defaults, None, None);
        assert_eq!((plain.seq, plain.ack), (None, None));
        let both = DesyncConfig {
            fake_seq_offset: 5,
            ..cfg.clone()
        };
        assert_eq!(
            fake(&pkt, &both, None, None).seq,
            Some(tcp.seq.wrapping_add(1005))
        );
        // Умолчания сдвигов — как у zapret.
        assert_eq!(
            (defaults.badseq_increment, defaults.badack_increment),
            (-10_000, -66_000)
        );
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
        // Опция 19/18 с подписью идёт после исходных опций, затем два NOP до границы слова.
        assert_eq!(&out[52..54], &[19, 18]);
        assert_eq!(&out[54..70], &[0xAB; 16]);
        assert_eq!(&out[70..72], &[1, 1]);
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

    #[test]
    fn markers_resolve_against_the_request() {
        let hello = testutil::client_hello("www.networksolutions.com", 600);
        let at = |bytes: &[u8], part: &[u8]| part.as_ptr() as usize - bytes.as_ptr() as usize;
        // Данные расширения SNI — начало списка имён.
        let (ext, host) = tls::client_hello_sni_at(&hello).unwrap();
        assert_eq!(host, b"www.networksolutions.com");
        assert_eq!(&hello[ext..ext + 2], &(host.len() as u16 + 3).to_be_bytes());
        let host_at = at(&hello, host);
        let marker = |marker, offset| SplitPos { marker, offset };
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
    fn multisplit_cuts_at_markers_too() {
        let hello = testutil::client_hello("www.youtube.com", 600);
        let bytes = packet(&hello);
        let pkt = Packet::parse(&bytes).unwrap();
        let (ext, host) = tls::client_hello_sni_at(&hello).unwrap();
        let host_at = host.as_ptr() as usize - hello.as_ptr() as usize;
        assert!(ext < host_at, "расширение раньше имени внутри него");
        let cfg = DesyncConfig {
            split: true,
            split_positions: vec![1],
            split_markers: vec![SplitPos::at(Marker::Host), SplitPos::at(Marker::SniExt)],
            ..DesyncConfig::default()
        };
        let mut parts = [Rewrite::default(); MAX_SPLIT_PARTS];
        // Позиции отсортированы: байт, до расширения, до имени, остаток.
        assert_eq!(multisplit(&pkt, &cfg, L7::Tls, None, &mut parts), Some(4));
        assert_eq!(parts[0].payload.unwrap().len(), 1);
        assert_eq!(parts[1].payload.unwrap().len(), ext - 1);
        assert_eq!(parts[2].payload.unwrap().len(), host_at - ext);
        assert_eq!(parts[3].payload.unwrap(), &hello[host_at..]);
        let seq = pkt.tcp().unwrap().seq;
        assert_eq!(parts[2].seq, Some(seq.wrapping_add(ext as u32)));
        // Не тот протокол — маркеры отброшены, осталась числовая позиция.
        assert_eq!(
            multisplit(&pkt, &cfg, L7::Unknown, None, &mut parts),
            Some(2)
        );
        // Маркер вне запроса и без числовых позиций — разрезать нечего.
        let stray = DesyncConfig {
            split_positions: Vec::new(),
            split_markers: vec![SplitPos::at(Marker::Method)],
            ..cfg.clone()
        };
        let mut parts = [Rewrite::default(); MAX_SPLIT_PARTS];
        assert_eq!(multisplit(&pkt, &stray, L7::Tls, None, &mut parts), None);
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
            let bytes = packet(&payload);
            let pkt = Packet::parse(&bytes).unwrap();
            let seq = pkt.tcp().unwrap().seq;
            let mut pattern = vec![0u8; payload.len()];
            fill_pattern(&mut pattern, &[0xAA, 0xBB]);
            let cfg = DesyncConfig {
                fakedsplit: true,
                fake_repeats: 6,
                split_positions: vec![10],
                ..DesyncConfig::default()
            };
            assert_eq!(
                fakedsplit(&pkt, &cfg, L7::Unknown, None, &pattern, &mut segments),
                Some(6)
            );
            let (first, part, again) = (&segments[0], &segments[1], &segments[2]);
            // Фейк первой части — шаблон с её смещения и длиной; повторён шесть раз.
            assert_eq!(first.rewrite.payload, Some(&pattern[..10]));
            assert_eq!((first.repeats, first.fake), (6, true));
            assert_eq!(part.rewrite.payload, Some(&payload[..10]));
            assert_eq!((part.repeats, part.fake), (1, false));
            assert_eq!(again.rewrite, first.rewrite);
            assert_eq!(segments[3].rewrite.payload, Some(&pattern[10..]));
            assert_eq!(segments[4].rewrite.payload, Some(&payload[10..]));
            assert_eq!(segments[5].rewrite.payload, Some(&pattern[10..]));
            assert_eq!(
                (first.rewrite.seq, part.rewrite.seq),
                (Some(seq), Some(seq))
            );
            assert_eq!(
                (segments[3].rewrite.seq, segments[4].rewrite.seq),
                (Some(seq + 10), Some(seq + 10))
            );
            assert_eq!(segments[3].repeats, 6);
        }

        // Маркер важнее числовой позиции; в неизвестном протоколе остаётся число.
        {
            let mut segments = [Segment::default(); FAKEDSPLIT_SEGMENTS];
            let hello = testutil::client_hello("www.youtube.com", 600);
            let bytes = packet(&hello);
            let pkt = Packet::parse(&bytes).unwrap();
            let ext = tls::client_hello_sni_at(&hello).unwrap().0;
            let pattern = vec![0u8; hello.len()];
            let cfg = DesyncConfig {
                fakedsplit: true,
                split_positions: vec![10],
                split_markers: vec![SplitPos {
                    marker: Marker::SniExt,
                    offset: 5,
                }],
                ..DesyncConfig::default()
            };
            assert_eq!(
                fakedsplit(&pkt, &cfg, L7::Tls, None, &pattern, &mut segments),
                Some(6)
            );
            assert_eq!(segments[1].rewrite.payload.unwrap().len(), ext + 5);
            assert_eq!(
                fakedsplit(&pkt, &cfg, L7::Unknown, None, &pattern, &mut segments),
                Some(6)
            );
            assert_eq!(segments[1].rewrite.payload.unwrap().len(), 10);
        }

        // Без позиций — первый байт; запрос в один байт не режется: фейк, запрос, фейк.
        {
            let mut segments = [Segment::default(); FAKEDSPLIT_SEGMENTS];
            let cfg = DesyncConfig {
                fakedsplit: true,
                ..DesyncConfig::default()
            };
            let two = packet(&[0x16, 0x03]);
            let pkt = Packet::parse(&two).unwrap();
            let one = packet(&[0x16]);
            let single = Packet::parse(&one).unwrap();
            assert_eq!(
                fakedsplit(&pkt, &cfg, L7::Unknown, None, &[0, 0], &mut segments),
                Some(6)
            );
            assert_eq!(segments[1].rewrite.payload.unwrap().len(), 1);
            assert_eq!(
                fakedsplit(&single, &cfg, L7::Unknown, None, &[0x55], &mut segments),
                Some(3)
            );
            assert_eq!(segments[0].rewrite.payload, Some(&[0x55][..]));
            assert_eq!(segments[1].rewrite.payload, Some(&[0x16][..]));
            assert!(!segments[1].fake);
            assert_eq!(segments[2].rewrite.payload, Some(&[0x55][..]));
            // Длиннее MAX_FAKE_LEN или шаблон не того размера — не режется.
            let big = packet(&vec![0; MAX_FAKE_LEN + 1]);
            let big = Packet::parse(&big).unwrap();
            assert!(fakedsplit(&big, &cfg, L7::Unknown, None, &[], &mut segments).is_none());
            assert!(
                fakedsplit(
                    &single,
                    &cfg,
                    L7::Unknown,
                    None,
                    &[0x55, 0x56],
                    &mut segments
                )
                .is_none()
            );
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
        // Не длиннее шаблона — конец шаблона.
        assert_eq!(
            fake_host(b"habr.com", Some(b"google.com"), &mut rng, &mut out).unwrap(),
            b"ogle.com"
        );
        assert_eq!(
            fake_host(b"google.com", Some(b"google.com"), &mut rng, &mut out).unwrap(),
            b"google.com"
        );
        // На один длиннее — пустой поддомен, на четыре — три знака перед точкой.
        assert_eq!(
            fake_host(b"googlle.com", Some(b"google.com"), &mut rng, &mut out).unwrap(),
            b".google.com"
        );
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
        let bytes = packet(&hello);
        let pkt = Packet::parse(&bytes).unwrap();
        let seq = pkt.tcp().unwrap().seq;
        let (at, len) = host_span(&hello, L7::Tls).unwrap();
        assert_eq!(&hello[at..at + len], b"www.youtube.com");
        let cfg = DesyncConfig {
            hostfakesplit: true,
            fake_repeats: 4,
            ..DesyncConfig::default()
        };
        // Чужое имя другой длины не годится; неизвестному протоколу имени нет.
        let mut segments = [Segment::default(); HOSTFAKESPLIT_SEGMENTS];
        assert!(hostfakesplit(&pkt, &cfg, L7::Tls, b"short", &mut segments).is_none());
        assert!(
            hostfakesplit(&pkt, &cfg, L7::Unknown, b"h8xmdba4tv7a.ya", &mut segments).is_none()
        );
        let forged = b"h8xmdba4tv7a.ya";
        assert_eq!(
            hostfakesplit(&pkt, &cfg, L7::Tls, forged, &mut segments),
            Some(5)
        );
        // Начало, фейк имени ×4, настоящее имя, снова фейк ×4, хвост.
        assert_eq!(segments[0].rewrite.payload, Some(&hello[..at]));
        assert_eq!((segments[0].repeats, segments[0].fake), (1, false));
        assert_eq!(segments[1].rewrite.payload, Some(&forged[..]));
        assert_eq!((segments[1].repeats, segments[1].fake), (4, true));
        assert_eq!(segments[2].rewrite.payload, Some(&hello[at..at + len]));
        assert_eq!((segments[2].repeats, segments[2].fake), (1, false));
        assert_eq!(segments[3].rewrite, segments[1].rewrite);
        assert_eq!(segments[4].rewrite.payload, Some(&hello[at + len..]));
        assert_eq!(
            (segments[0].rewrite.seq, segments[1].rewrite.seq),
            (Some(seq), Some(seq.wrapping_add(at as u32)))
        );
        assert_eq!(
            (segments[2].rewrite.seq, segments[4].rewrite.seq),
            (
                Some(seq.wrapping_add(at as u32)),
                Some(seq.wrapping_add((at + len) as u32))
            )
        );
        // Другой порядок: хвост уходит раньше настоящего имени, второго фейка нет.
        let alt = DesyncConfig {
            hfs_altorder: true,
            ..cfg
        };
        let mut segments = [Segment::default(); HOSTFAKESPLIT_SEGMENTS];
        assert_eq!(
            hostfakesplit(&pkt, &alt, L7::Tls, forged, &mut segments),
            Some(4)
        );
        assert_eq!(segments[2].rewrite.payload, Some(&hello[at + len..]));
        assert_eq!(segments[3].rewrite.payload, Some(&hello[at..at + len]));
        // Имя в HTTP находится так же.
        let req = testutil::http_request("www.youtube.com");
        let request = packet(&req);
        let req = Packet::parse(&request).unwrap();
        let (at, len) = host_span(req.payload(), L7::Http).unwrap();
        assert_eq!(&req.payload()[at..at + len], b"www.youtube.com");
        assert_eq!(
            hostfakesplit(&req, &alt, L7::Http, forged, &mut segments),
            Some(4)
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
}
