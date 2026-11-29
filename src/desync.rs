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

/// Разрезает нагрузку TCP-сегмента на части и складывает их в `out`.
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
    mss: Option<u16>,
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

    // Без MSS потока негабаритную часть нечем разрезать — перекрытие отменяется, если
    // первая часть вместе с ним не влезает в MTU. С MSS часть уйдёт сегментами по [`segment`].
    let overlap = match mss {
        Some(_) => cfg.split_overlap.len(),
        None if pkt.payload + cfg.split_overlap.len() + positions[0] <= cfg.mtu => {
            cfg.split_overlap.len()
        }
        None => 0,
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
            assert_eq!(multisplit(pkt, cfg, mss, &mut parts), Some(2));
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
        assert_eq!(multisplit(&pkt, &cfg, Some(536), &mut parts), Some(2));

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
