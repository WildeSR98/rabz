use super::*;
use crate::config::{IpIdMode, SplitPos, TlsFakeMod};
use crate::desync;
use crate::packet::TCP_PSH;
use crate::testutil;

const CLIENT: [u8; 4] = [10, 0, 0, 2];
const SERVER: [u8; 4] = [1, 2, 3, 4];

/// Воздействие с правкой аргументов.
fn action(kind: ActionKind, edit: impl FnOnce(&mut Action)) -> Action {
    let mut action = Action::new(kind);
    edit(&mut action);
    action
}

/// Серия цепочки по пакету: все воздействия разрешены, MSS потока неизвестен.
fn run(
    actions: &[Action],
    kind: PayloadKind,
    udp: bool,
    bytes: &[u8],
    request: Option<&[u8]>,
) -> Series {
    series_of(actions, kind, udp, bytes, request, None, u64::MAX)
}

/// Серия по исходящему пакету TCP с правкой окна из решения: вид нагрузки,
/// маска воздействий и сама правка.
fn series_window(
    actions: &[Action],
    kind: PayloadKind,
    bytes: &[u8],
    active: u64,
    window: WindowEdit,
) -> Series {
    let pkt = Packet::parse(bytes).unwrap();
    let chain = Chain {
        kind,
        udp: false,
        mss: None,
        active,
        request: None,
        window,
        replay: false,
    };
    let mut rng = Rng::new(5);
    let mut scratch = [0u8; 4096];
    let mut pattern = [0u8; crate::decide::ASSEMBLY_MAX];
    build_series(actions, &chain, &pkt, &mut rng, &mut scratch, &mut pattern)
}

#[allow(clippy::too_many_arguments)]
fn series_of(
    actions: &[Action],
    kind: PayloadKind,
    udp: bool,
    bytes: &[u8],
    request: Option<&[u8]>,
    mss: Option<u16>,
    active: u64,
) -> Series {
    let pkt = Packet::parse(bytes).unwrap();
    let chain = Chain {
        kind,
        udp,
        mss,
        active,
        request,
        window: WindowEdit::default(),
        replay: false,
    };
    let mut rng = Rng::new(5);
    let mut scratch = [0u8; 4096];
    let mut pattern = [0u8; crate::decide::ASSEMBLY_MAX];
    build_series(actions, &chain, &pkt, &mut rng, &mut scratch, &mut pattern)
}

/// Нагрузки пакетов серии в порядке отправки.
fn payloads(series: &Series) -> Vec<&[u8]> {
    series
        .packets
        .iter()
        .map(|built| Packet::parse(&built.0).unwrap().payload())
        .collect()
}

/// Номера последовательности пакетов серии.
fn seqs(series: &Series) -> Vec<u32> {
    series
        .packets
        .iter()
        .map(|built| Packet::parse(&built.0).unwrap().tcp().unwrap().seq)
        .collect()
}

/// TTL пакетов серии.
fn ttls(series: &Series) -> Vec<u8> {
    series.packets.iter().map(|built| built.0[8]).collect()
}

/// `ip_id` пакетов серии.
fn ip_ids(series: &Series) -> Vec<u16> {
    series
        .packets
        .iter()
        .map(|built| u16::from_be_bytes([built.0[4], built.0[5]]))
        .collect()
}

/// Число отправок и признак фейка у пакетов серии.
fn counts(series: &Series) -> Vec<(u8, bool)> {
    series
        .packets
        .iter()
        .map(|built| (built.1, built.2))
        .collect()
}

fn tls_packet(hello: &[u8], seq: u32) -> Vec<u8> {
    testutil::tcp_ipv4(CLIENT, SERVER, 51_000, 443, seq, true, hello)
}

#[test]
fn fake_from_a_file_keeps_ttl_and_shifts_the_timestamp() {
    // Как в захвате zapret: фейк из файла, TTL исходный, TSval сдвинут назад на 600000.
    let blob = testutil::client_hello("www.google.com", 0);
    let fake = action(ActionKind::Fake, |a| {
        a.standard.repeats = 8;
        a.standard.tcp_ts = Some(-600_000);
        a.standard.ip_id = IpIdMode::Zero;
        a.args.blobs = vec![blob.clone()];
    });
    let hello = testutil::client_hello("www.youtube.com", 1200);
    let bytes = testutil::tcp_ipv4_with_timestamp(
        CLIENT, SERVER, 51_000, 443, 7, 70_160_968, 0, true, &hello,
    );
    let series = run(
        std::slice::from_ref(&fake),
        PayloadKind::TlsClientHello,
        false,
        &bytes,
        None,
    );
    assert!(!series.split && !series.broken && !series.skipped);
    // Повторы уходят одними и теми же байтами: пакет в серии один, счёт — при нём.
    assert_eq!(series.packets.len(), 1);
    let (packet, repeats, is_fake) = &series.packets[0];
    assert_eq!((*repeats, *is_fake), (8, true));
    let parsed = Packet::parse(packet).unwrap();
    assert_eq!(parsed.payload(), &blob[..]);
    assert_eq!(packet[8], bytes[8], "TTL фейка равен TTL запроса");
    assert_eq!(
        parsed.tcp().unwrap().seq,
        7,
        "номер последовательности исходный"
    );
    assert_eq!(
        desync::tcp_tsval(&parsed),
        Some(70_160_968u32.wrapping_sub(600_000))
    );
    assert_eq!(&packet[4..6], &0u16.to_be_bytes(), "ip_id обнулён");
    assert!(testutil::checksums_valid(packet));
}

#[test]
fn fake_copy_of_the_request_keeps_low_ttl_behaviour() {
    // Профиль из командной строки: фейк — копия запроса с TTL 7, номер и
    // таймштамп не тронуты.
    let fake = action(ActionKind::Fake, |a| a.args.fake_ttl = Some(7));
    let hello = testutil::client_hello("www.youtube.com", 512);
    let bytes = tls_packet(&hello, 7);
    let series = run(
        std::slice::from_ref(&fake),
        PayloadKind::TlsClientHello,
        false,
        &bytes,
        None,
    );
    assert_eq!(payloads(&series), [hello.as_slice()]);
    let packet = &series.packets[0].0;
    assert_eq!(packet[8], 7);
    assert_eq!(bytes[8], 64, "оригинал не тронут");
    assert_eq!(packet.len(), bytes.len());
    // Первый сгенерированный пакет — с ip_id оригинала.
    assert_eq!(ip_ids(&series), [0x1234]);
    assert!(testutil::checksums_valid(packet));
}

#[test]
fn truncated_fake_with_sequence_offset_recomputes_transport_checksum() {
    let fake = action(ActionKind::Fake, |a| {
        a.args.fake_ttl = Some(3);
        a.standard.tcp_seq = Some(12345);
        a.args.fake_len = 64;
    });
    let hello = testutil::client_hello("www.youtube.com", 1200);
    let bytes = tls_packet(&hello, 7);
    let series = run(
        std::slice::from_ref(&fake),
        PayloadKind::TlsClientHello,
        false,
        &bytes,
        None,
    );
    let packet = &series.packets[0].0;
    let parsed = Packet::parse(packet).unwrap();
    assert_eq!(parsed.payload(), &hello[..64]);
    assert_eq!(parsed.tcp().unwrap().seq, 7u32.wrapping_add(12345));
    assert_eq!(packet[8], 3);
    assert!(testutil::checksums_valid(packet));

    // То же для UDP: номер последовательности к нему не относится.
    let datagram = [vec![0xC0, 0, 0, 0, 1], vec![0x33; 100]].concat();
    let bytes = testutil::udp_ipv4(CLIENT, SERVER, 5000, 443, &datagram);
    let series = run(
        std::slice::from_ref(&fake),
        PayloadKind::QuicInitial,
        true,
        &bytes,
        None,
    );
    let packet = &series.packets[0].0;
    let parsed = Packet::parse(packet).unwrap();
    assert!(matches!(parsed.l4, packet::L4::Udp));
    assert_eq!(parsed.payload(), &datagram[..64]);
    assert_eq!(packet[8], 3);
    assert!(testutil::checksums_valid(packet));
}

#[test]
fn fake_over_ipv6_sets_hop_limit() {
    let fake = action(ActionKind::Fake, |a| a.args.fake_ttl = Some(3));
    let hello = testutil::client_hello("www.youtube.com", 512);
    let bytes = testutil::tcp_ipv6(&hello);
    let series = run(
        std::slice::from_ref(&fake),
        PayloadKind::TlsClientHello,
        false,
        &bytes,
        None,
    );
    assert_eq!(payloads(&series), [hello.as_slice()]);
    let packet = &series.packets[0].0;
    assert_eq!(packet[7], 3, "Hop Limit вместо TTL");
    assert!(testutil::checksums_valid(packet));
}

#[test]
fn fakes_need_a_timestamp_when_fooled_by_it() {
    let fake = action(ActionKind::Fake, |a| a.standard.tcp_ts = Some(-600_000));
    let hello = testutil::client_hello("www.youtube.com", 512);
    // Без опции Timestamps фейк с таким дурением не отправляется: запрос пройдёт как есть.
    let plain = tls_packet(&hello, 7);
    let series = run(
        std::slice::from_ref(&fake),
        PayloadKind::TlsClientHello,
        false,
        &plain,
        None,
    );
    assert!(series.packets.is_empty());
    assert!(series.skipped);
    assert!(!series.broken);
    // С опцией — отправляется.
    let stamped =
        testutil::tcp_ipv4_with_timestamp(CLIENT, SERVER, 51_000, 443, 7, 1, 0, true, &hello);
    let series = run(
        std::slice::from_ref(&fake),
        PayloadKind::TlsClientHello,
        false,
        &stamped,
        None,
    );
    assert_eq!(payloads(&series), [hello.as_slice()]);
    assert!(!series.skipped);
}

#[test]
fn tls_mod_randomizes_and_copies_the_session_into_the_fake() {
    let request = testutil::client_hello("www.youtube.com", 0);
    assert_eq!(
        request[43], 32,
        "сеанс запроса — 32 байта, как у встроенного фейка"
    );
    let build = |rnd: bool, dup_sid: bool| {
        action(ActionKind::Fake, |a| {
            a.args.blobs = vec![tlsfake::BUILTIN.to_vec()];
            a.args.tls_mod = TlsFakeMod { rnd, dup_sid };
        })
    };
    let bytes = tls_packet(&request, 7);
    let blob = tlsfake::BUILTIN.to_vec();
    // `rnd`: random и session id фейка случайны, остальное как было.
    let series = run(
        &[build(true, false)],
        PayloadKind::TlsClientHello,
        false,
        &bytes,
        None,
    );
    let payload = payloads(&series)[0];
    assert_eq!(&payload[..11], &blob[..11]);
    assert_ne!(&payload[11..43], &blob[11..43], "random заменён");
    assert_ne!(&payload[44..76], &blob[44..76], "сеанс заменён");
    assert_eq!(&payload[76..], &blob[76..]);
    // `dupsid`: session id — из запроса, random остаётся.
    let series = run(
        &[build(false, true)],
        PayloadKind::TlsClientHello,
        false,
        &bytes,
        None,
    );
    let payload = payloads(&series)[0];
    assert_eq!(&payload[44..76], &request[44..76]);
    assert_eq!(&payload[11..43], &blob[11..43]);
    assert!(testutil::checksums_valid(&series.packets[0].0));
}

#[test]
fn several_blobs_go_each_as_its_own_series() {
    let fake = action(ActionKind::Fake, |a| {
        a.args.blobs = vec![vec![1], vec![2, 2]];
        a.standard.repeats = 3;
        a.args.fake_ttl = Some(7);
    });
    let bytes = tls_packet(&testutil::client_hello("a.example", 0), 7);
    let series = run(
        std::slice::from_ref(&fake),
        PayloadKind::TlsClientHello,
        false,
        &bytes,
        None,
    );
    assert_eq!(payloads(&series), [[1].as_slice(), [2, 2].as_slice()]);
    assert_eq!(counts(&series), [(3, true), (3, true)]);
    assert_eq!(ip_ids(&series), [0x1234, 0x1235]);
}

#[test]
fn multisplit_matches_the_captured_zapret_layout() {
    // Перекрытие 5 на шаблоне из 4 байт: шаблон зацикливается.
    let split = action(ActionKind::Multisplit, |a| {
        a.args.positions = vec![SplitPos::after(1)];
        a.args.overlap = crate::config::overlap_from(&[0xAA, 0xBB, 0xCC, 0xDD], 5);
    });
    let hello = testutil::client_hello("www.youtube.com", 512);
    let bytes = tls_packet(&hello, 1000);
    let series = run(
        std::slice::from_ref(&split),
        PayloadKind::TlsClientHello,
        false,
        &bytes,
        None,
    );
    assert!(series.split, "оригинал отбрасывается");
    assert_eq!(series.packets.len(), 2);
    // Первая часть: перекрытие + первый байт запроса, номер сдвинут назад на перекрытие.
    // Вторая: остаток запроса сразу за первым байтом.
    assert_eq!(
        payloads(&series),
        [
            [0xAA, 0xBB, 0xCC, 0xDD, 0xAA, hello[0]].as_slice(),
            &hello[1..]
        ]
    );
    assert_eq!(seqs(&series), [1000 - 5, 1001]);
    // Флаги и TTL у обеих частей исходные; части — не фейки.
    for built in &series.packets {
        assert_eq!(
            Packet::parse(&built.0).unwrap().tcp().unwrap().flags & TCP_PSH,
            TCP_PSH
        );
        assert!(!built.2);
        assert!(testutil::checksums_valid(&built.0));
    }
    assert_eq!(ttls(&series), [bytes[8]; 2]);
}

#[test]
fn multidisorder_sends_the_parts_from_the_last() {
    let split = action(ActionKind::Multidisorder, |a| {
        a.args.positions = vec![SplitPos::after(2), SplitPos::after(5)];
    });
    let hello = testutil::client_hello("www.youtube.com", 512);
    let bytes = tls_packet(&hello, 7);
    let series = run(
        std::slice::from_ref(&split),
        PayloadKind::TlsClientHello,
        false,
        &bytes,
        None,
    );
    assert!(series.split);
    assert_eq!(payloads(&series), [&hello[5..], &hello[2..5], &hello[..2]]);
    assert_eq!(seqs(&series), [12, 9, 7]);
}

#[test]
fn multisplit_positions_are_sorted_and_bounded() {
    let beyond = SplitPos {
        marker: None,
        offset: 100_000,
    };
    let split = action(ActionKind::Multisplit, |a| {
        a.args.positions = vec![
            SplitPos::after(600),
            SplitPos::after(5),
            SplitPos::after(0),
            SplitPos::after(5),
            beyond,
        ];
    });
    let hello = testutil::client_hello("www.youtube.com", 1200);
    let bytes = tls_packet(&hello, 7);
    let series = run(
        std::slice::from_ref(&split),
        PayloadKind::TlsClientHello,
        false,
        &bytes,
        None,
    );
    assert_eq!(series.packets.len(), 3);
    assert_eq!(seqs(&series), [7, 12, 607]);
    let mut reassembled = Vec::new();
    for part in payloads(&series) {
        reassembled.extend_from_slice(part);
    }
    assert_eq!(reassembled, hello);

    // Нет ни одной допустимой позиции — разреза нет: запрос пройдёт как есть.
    let none = action(ActionKind::Multisplit, |a| {
        a.args.positions = vec![SplitPos::after(0), beyond];
    });
    let series = run(&[none], PayloadKind::TlsClientHello, false, &bytes, None);
    assert!(series.packets.is_empty());
    assert!(!series.split);
}

#[test]
fn overlap_is_cancelled_when_it_would_not_fit_the_mtu() {
    let hello = testutil::client_hello("www.youtube.com", 512);
    let bytes = tls_packet(&hello, 7);
    let tight = action(ActionKind::Multisplit, |a| {
        a.args.positions = vec![SplitPos::after(1)];
        a.args.overlap = vec![0xEE; 1480];
    });
    let series = run(&[tight], PayloadKind::TlsClientHello, false, &bytes, None);
    // Заголовки 40 + перекрытие 1480 + 1 байт = 1521 > 1500: перекрытие отменено.
    assert_eq!(payloads(&series), [&hello[..1], &hello[1..]]);
    assert_eq!(seqs(&series), [7, 8]);

    // При большем MTU перекрытие остаётся.
    let roomy = action(ActionKind::Multisplit, |a| {
        a.args.mtu = 1600;
        a.args.positions = vec![SplitPos::after(1)];
        a.args.overlap = vec![0xEE; 1480];
    });
    let series = run(&[roomy], PayloadKind::TlsClientHello, false, &bytes, None);
    assert_eq!(series.packets.len(), 2);
    assert_eq!(payloads(&series)[0].len(), 1481);
    assert_eq!(seqs(&series), [7u32.wrapping_sub(1480), 8]);
    assert!(testutil::checksums_valid(&series.packets[0].0));
}

#[test]
fn generated_ip_id_counts_from_the_original_through_the_chain() {
    let hello = testutil::client_hello("www.youtube.com", 512);
    let bytes = tls_packet(&hello, 7);
    // Фейк и разрез на две части: номера идут по цепочке, повтор — те же байты.
    let actions = vec![
        action(ActionKind::Fake, |a| {
            a.args.fake_ttl = Some(7);
            a.standard.repeats = 2;
        }),
        action(ActionKind::Multisplit, |a| {
            a.args.positions = vec![SplitPos::after(2)];
        }),
    ];
    let series = run(&actions, PayloadKind::TlsClientHello, false, &bytes, None);
    // Фейки ложатся перед частями разреза.
    assert_eq!(
        payloads(&series),
        [hello.as_slice(), &hello[..2], &hello[2..]]
    );
    assert_eq!(counts(&series), [(2, true), (1, false), (1, false)]);
    assert_eq!(ip_ids(&series), [0x1234, 0x1235, 0x1236]);
    assert!(series.split);

    // `zero` на всей цепочке — нули у всех.
    let actions = vec![
        action(ActionKind::Fake, |a| {
            a.standard.ip_id = IpIdMode::Zero;
            a.args.fake_ttl = Some(7);
        }),
        action(ActionKind::Multisplit, |a| {
            a.standard.ip_id = IpIdMode::Zero;
            a.args.positions = vec![SplitPos::after(2)];
        }),
    ];
    let series = run(&actions, PayloadKind::TlsClientHello, false, &bytes, None);
    assert_eq!(ip_ids(&series), [0, 0, 0]);
}

#[test]
fn only_the_actions_marked_in_the_mask_run() {
    let hello = testutil::client_hello("www.youtube.com", 512);
    let bytes = tls_packet(&hello, 7);
    let actions = vec![
        action(ActionKind::Fake, |a| a.args.fake_ttl = Some(7)),
        action(ActionKind::Multisplit, |a| {
            a.args.positions = vec![SplitPos::after(2)];
        }),
    ];
    // Разрешён только разрез — второе воздействие цепочки.
    let series = series_of(
        &actions,
        PayloadKind::TlsClientHello,
        false,
        &bytes,
        None,
        None,
        0b10,
    );
    assert_eq!(payloads(&series), [&hello[..2], &hello[2..]]);
    // Разрешён только фейк: разреза нет, оригинал проходит за фейком.
    let series = series_of(
        &actions,
        PayloadKind::TlsClientHello,
        false,
        &bytes,
        None,
        None,
        0b01,
    );
    assert_eq!(payloads(&series), [hello.as_slice()]);
    assert!(!series.split);
}

#[test]
fn assembled_request_is_split_as_one_block() {
    // ClientHello в двух сегментах: части строятся из всего блока с заголовками
    // первого сегмента; сам второй сегмент отправителем уже не нужен.
    let block = testutil::client_hello_sni_last("www.youtube.com", 1800);
    let first = tls_packet(&block[..1200], 100);
    let split = action(ActionKind::Multisplit, |a| {
        a.args.positions = vec![SplitPos::after(2), SplitPos::after(1500)];
    });
    let series = run(
        &[split],
        PayloadKind::TlsClientHello,
        false,
        &first,
        Some(&block),
    );
    assert!(series.split);
    assert_eq!(
        payloads(&series),
        [&block[..2], &block[2..1500], &block[1500..]]
    );
    assert_eq!(seqs(&series), [100, 102, 1600]);
    assert_eq!(series.packets[1].0.len(), 40 + 1498);
}

#[test]
fn parts_longer_than_mss_are_segmented() {
    // Часть длиннее MSS до провода не доходит: она режется на сегменты, как их
    // резал бы стек, — номер каждого следующий за предыдущим.
    let block = testutil::client_hello_sni_last("www.youtube.com", 1800);
    let first = tls_packet(&block[..1200], 100);
    let split = action(ActionKind::Multisplit, |a| {
        a.args.positions = vec![SplitPos::after(2), SplitPos::after(1500)];
    });
    let series = series_of(
        &[split],
        PayloadKind::TlsClientHello,
        false,
        &first,
        Some(&block),
        Some(536),
        u64::MAX,
    );
    let lengths: Vec<usize> = payloads(&series).iter().map(|part| part.len()).collect();
    assert_eq!(lengths, [2, 536, 536, 426, 300]);
    assert_eq!(seqs(&series), [100, 102, 638, 1174, 1600]);
    let mut reassembled = Vec::new();
    for built in &series.packets {
        assert!(testutil::checksums_valid(&built.0));
        reassembled.extend_from_slice(Packet::parse(&built.0).unwrap().payload());
    }
    assert_eq!(reassembled, block);
}

#[test]
fn fakedsplit_surrounds_the_parts_with_pattern_fakes() {
    // Разрез по умолчанию — после второго байта; фейки несут шаблон с тем же
    // смещением, что и часть, которую они подменяют.
    let split = action(ActionKind::Fakedsplit, |a| {
        a.args.fakedsplit_pattern = vec![0xAA, 0xBB];
        a.args.fake_ttl = Some(7);
    });
    let hello = testutil::client_hello("www.youtube.com", 512);
    let bytes = tls_packet(&hello, 7);
    let series = run(
        std::slice::from_ref(&split),
        PayloadKind::TlsClientHello,
        false,
        &bytes,
        None,
    );
    assert!(series.split);
    let tail: Vec<u8> = (2..hello.len())
        .map(|at| if at % 2 == 0 { 0xAA } else { 0xBB })
        .collect();
    assert_eq!(
        payloads(&series),
        [
            [0xAA, 0xBB].as_slice(),
            &hello[..2],
            [0xAA, 0xBB].as_slice(),
            tail.as_slice(),
            &hello[2..],
            tail.as_slice()
        ]
    );
    // Фейки — с TTL фейка, части — с исходным; номера — исходный, у второй
    // тройки — за разрезом.
    assert_eq!(ttls(&series), [7, 64, 7, 7, 64, 7]);
    assert_eq!(seqs(&series), [7, 7, 7, 9, 9, 9]);
    assert_eq!(
        counts(&series),
        [
            (1, true),
            (1, false),
            (1, true),
            (1, true),
            (1, false),
            (1, true)
        ]
    );

    // `nofake1` и `nofake3` снимают фейки перед частями.
    let bare = action(ActionKind::Fakedsplit, |a| {
        a.args.nofake = [true, false, true, false];
    });
    let series = run(&[bare], PayloadKind::TlsClientHello, false, &bytes, None);
    let zeros = vec![0u8; hello.len() - 2];
    assert_eq!(
        payloads(&series),
        [
            &hello[..2],
            [0, 0].as_slice(),
            &hello[2..],
            zeros.as_slice()
        ]
    );
}

#[test]
fn hostfakesplit_sends_the_host_between_fakes_of_a_forged_name() {
    let split = action(ActionKind::Hostfakesplit, |a| {
        a.args.host = Some("google.com".to_owned());
        a.standard.repeats = 4;
        a.args.fake_ttl = Some(7);
    });
    let hello = testutil::client_hello("www.youtube.com", 600);
    let bytes = tls_packet(&hello, 7);
    let series = run(
        std::slice::from_ref(&split),
        PayloadKind::TlsClientHello,
        false,
        &bytes,
        None,
    );
    assert!(series.split);
    // Начало, фейк имени ×4, настоящее имя, снова фейк ×4, хвост.
    assert_eq!(series.packets.len(), 5);
    let (at, len) = desync::host_span(&hello, L7::Tls).unwrap();
    assert_eq!(&hello[at..at + len], b"www.youtube.com");
    let parts = payloads(&series);
    assert_eq!(parts[0], &hello[..at]);
    assert_eq!(parts[2], &hello[at..at + len]);
    assert_eq!(parts[4], &hello[at + len..]);
    // Имя длиннее шаблона на пять: случайные знаки, точка, шаблон.
    assert_eq!(parts[1].len(), len);
    assert_eq!(&parts[1][4..], b".google.com");
    assert!(
        parts[1][..4]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric())
    );
    assert_eq!(parts[3], parts[1]);
    assert_eq!(
        counts(&series),
        [(1, false), (4, true), (1, false), (4, true), (1, false)]
    );
    assert_eq!(ttls(&series), [64, 7, 64, 7, 64]);
    let at = at as u32;
    let len = len as u32;
    assert_eq!(seqs(&series), [7, 7 + at, 7 + at, 7 + at, 7 + at + len]);
    for built in &series.packets {
        assert!(testutil::checksums_valid(&built.0));
    }
}

#[test]
fn a_split_with_timestamp_fooling_needs_the_option() {
    // Дурение по таймштампу без опции не сработает: разрез не делается, запрос
    // проходит целиком.
    let split = action(ActionKind::Multisplit, |a| {
        a.args.positions = vec![SplitPos::after(2)];
        a.standard.tcp_ts = Some(-600_000);
    });
    let hello = testutil::client_hello("www.youtube.com", 512);
    let plain = tls_packet(&hello, 7);
    let series = run(
        std::slice::from_ref(&split),
        PayloadKind::TlsClientHello,
        false,
        &plain,
        None,
    );
    assert!(series.packets.is_empty());
    assert!(!series.split);
    assert!(series.skipped);
    let stamped =
        testutil::tcp_ipv4_with_timestamp(CLIENT, SERVER, 51_000, 443, 7, 1, 0, true, &hello);
    let series = run(
        std::slice::from_ref(&split),
        PayloadKind::TlsClientHello,
        false,
        &stamped,
        None,
    );
    assert!(series.split);
    assert_eq!(series.packets.len(), 2);
}

#[test]
fn a_small_buffer_breaks_the_series_instead_of_truncating_it() {
    let split = action(ActionKind::Multisplit, |a| {
        a.args.positions = vec![SplitPos::after(2)];
    });
    let hello = testutil::client_hello("www.youtube.com", 512);
    let bytes = tls_packet(&hello, 7);
    let pkt = Packet::parse(&bytes).unwrap();
    let chain = Chain {
        kind: PayloadKind::TlsClientHello,
        udp: false,
        mss: None,
        active: u64::MAX,
        request: None,
        window: WindowEdit::default(),
        replay: false,
    };
    let mut rng = Rng::new(5);
    let mut scratch = [0u8; 16];
    let mut pattern = [0u8; 16];
    let series = build_series(&[split], &chain, &pkt, &mut rng, &mut scratch, &mut pattern);
    assert!(series.broken);
    assert!(!series.split);
}

/// Датаграмма QUIC Initial первой версии: DCID 8 байт, SCID нет, 1200 байт.
fn initial(version: u32) -> Vec<u8> {
    testutil::quic_initial(
        version,
        &[0x11; 8],
        0,
        &testutil::crypto_frame(0, &[1]),
        1200,
    )
}

/// Датаграмма на 443 с `ip_id` 0x1234 и TTL 128 — как в захвате оригинала.
fn datagram(payload: &[u8]) -> Vec<u8> {
    let mut bytes = testutil::udp_ipv4(CLIENT, SERVER, 47001, 443, payload);
    bytes[8] = 128;
    testutil::fix_checksums(&mut bytes);
    bytes
}

/// Цепочка профилей Domain Quic стратегий ALT, ALT4 и FAKE TLS AUTO: два фейка
/// и третье воздействие; `repeats` — повторы первого фейка.
fn quic_profile(repeats: u8, third: ActionKind, tune: impl FnOnce(&mut Action)) -> Vec<Action> {
    vec![
        action(ActionKind::Fake, |a| {
            a.standard.repeats = repeats;
            a.args.blobs = vec![vec![0xC3; 1250]];
        }),
        action(ActionKind::Fake, |a| {
            a.args.blobs = vec![vec![0xDB; 1200]];
        }),
        action(third, tune),
    ]
}

#[test]
fn send_copies_the_datagram_with_the_original_ip_id() {
    // Как в захвате оригинала (ALT, Domain Quic): фейк x4, фейк, копия запроса
    // с номером оригинала, затем сам запрос.
    let request = initial(1);
    let bytes = datagram(&request);
    let actions = quic_profile(4, ActionKind::Send, |_| {});
    let series = run(&actions, PayloadKind::QuicInitial, true, &bytes, None);
    assert!(!series.split && !series.broken && series.replaced.is_none());
    assert_eq!(counts(&series), [(4, true), (1, true), (1, true)]);
    assert_eq!(ip_ids(&series), [0x1234, 0x1235, 0x1234]);
    assert_eq!(payloads(&series)[2], request.as_slice());
    assert_eq!(ttls(&series), [128; 3]);
    assert!(
        series
            .packets
            .iter()
            .all(|built| testutil::checksums_valid(&built.0))
    );

    // Свои повтор и `ip_id` у копии — как у любого сгенерированного пакета.
    let actions = quic_profile(4, ActionKind::Send, |a| {
        a.standard.repeats = 2;
        a.standard.ip_id = IpIdMode::Zero;
    });
    let series = run(&actions, PayloadKind::QuicInitial, true, &bytes, None);
    assert_eq!(counts(&series), [(4, true), (1, true), (2, true)]);
    assert_eq!(ip_ids(&series), [0x1234, 0x1235, 0]);
}

#[test]
fn quic_upgrade_adds_a_version_2_initial_after_the_fakes() {
    // Как в захвате оригинала (ALT7, Domain Quic): фейк x6, затем Initial
    // второй версии с идентификаторами запроса и нулями до 1200 байт; запрос проходит.
    let request = initial(1);
    let bytes = datagram(&request);
    let actions = vec![
        action(ActionKind::Fake, |a| {
            a.standard.repeats = 6;
            a.args.blobs = vec![vec![0xC3; 1200]];
        }),
        Action::new(ActionKind::QuicUpgrade),
    ];
    let series = run(&actions, PayloadKind::QuicInitial, true, &bytes, None);
    assert!(!series.split && !series.broken && series.replaced.is_none());
    assert_eq!(counts(&series), [(6, true), (1, true)]);
    assert_eq!(ip_ids(&series), [0x1234, 0x1235]);
    let upgrade = payloads(&series)[1];
    assert_eq!(upgrade.len(), crate::desync::QUIC_UPGRADE_LEN);
    assert_eq!(&upgrade[..6], &[0xd0, 0x6b, 0x33, 0x43, 0xcf, 8]);
    assert_eq!(&upgrade[5..15], &request[5..15]);
    assert!(upgrade[15..].iter().all(|&byte| byte == 0));
    assert!(
        series
            .packets
            .iter()
            .all(|built| testutil::checksums_valid(&built.0))
    );

    // Не первая версия — фейка нет, запрос проходит без воздействий.
    let bytes = datagram(&initial(0x6b33_43cf));
    let series = run(&actions, PayloadKind::QuicInitial, true, &bytes, None);
    assert_eq!(counts(&series), [(6, true)]);
    assert!(!series.split);
}

#[test]
fn udplen_replaces_the_datagram_and_keeps_its_ip_id() {
    // Как в захвате оригинала (ALT4, Domain Quic): фейк x2, фейк, затем датаграмма
    // 1232 байта — запрос с 32 нулями в конце и номером оригинала — вместо запроса.
    let request = initial(1);
    let bytes = datagram(&request);
    let udplen = |a: &mut Action| {
        a.args.increment = 32;
        a.args.min = 1200;
        a.args.max = 1300;
    };
    let series = run(
        &quic_profile(2, ActionKind::Udplen, udplen),
        PayloadKind::QuicInitial,
        true,
        &bytes,
        None,
    );
    assert!(!series.split && !series.broken && !series.skipped);
    assert_eq!(counts(&series), [(2, true), (1, true)]);
    assert_eq!(ip_ids(&series), [0x1234, 0x1235]);
    let replaced = Packet::parse(series.replaced.as_deref().unwrap()).unwrap();
    assert_eq!(replaced.payload().len(), 1232);
    assert_eq!(&replaced.payload()[..1200], request.as_slice());
    assert!(replaced.payload()[1200..].iter().all(|&byte| byte == 0));
    assert_eq!(series.replaced.as_deref().unwrap()[4..6], [0x12, 0x34]);
    assert_eq!(series.replaced.as_deref().unwrap()[8], 128);
    assert!(testutil::checksums_valid(
        series.replaced.as_deref().unwrap()
    ));

    // Длина вне пределов — датаграмма не меняется.
    let bytes = datagram(&request[..300]);
    let series = run(
        &quic_profile(2, ActionKind::Udplen, udplen),
        PayloadKind::Unknown,
        true,
        &bytes,
        None,
    );
    assert!(series.replaced.is_none());
    assert_eq!(counts(&series), [(2, true), (1, true)]);
}

#[test]
fn actions_after_udplen_see_the_lengthened_datagram() {
    // `udplen` меняет датаграмму до того, как её скопирует `send`.
    let request = initial(1);
    let bytes = datagram(&request);
    let actions = vec![
        action(ActionKind::Udplen, |a| {
            a.args.increment = 32;
        }),
        Action::new(ActionKind::Send),
    ];
    let series = run(&actions, PayloadKind::QuicInitial, true, &bytes, None);
    assert_eq!(payloads(&series)[0].len(), 1232);
    assert_eq!(
        series.replaced.as_deref().map(|bytes| bytes.len()),
        Some(1232 + 28)
    );
}

// --- Правки окна (`Youtube WS`) ----------------------------------------------

const FLAG_RST: u8 = 0x04;
const FLAG_ACK: u8 = 0x10;

/// SYN клиента: окно 65535, MSS 1460, NOP, множитель 8, SACK permitted, Timestamps.
fn syn_bytes() -> Vec<u8> {
    testutil::tcp_ipv4_options(
        CLIENT,
        SERVER,
        51_000,
        443,
        1000,
        0,
        0x02,
        65535,
        &testutil::syn_options(1460, 8, 7_200_887, 0),
        &[],
    )
}

fn windows(series: &Series) -> Vec<u16> {
    series
        .packets
        .iter()
        .map(|built| Packet::parse(&built.0).unwrap().tcp().unwrap().window)
        .collect()
}

#[test]
fn window_edit_goes_to_the_original_and_the_whole_series() {
    // Правка окна из решения: окно несут и фейки, и сам пакет; нагрузка на месте.
    let blob = testutil::client_hello("www.google.com", 0);
    let fake = action(ActionKind::Fake, |a| {
        a.args.blobs = vec![blob];
        a.standard.repeats = 2;
    });
    let hello = testutil::client_hello("www.youtube.com", 0);
    let bytes = testutil::tcp_ipv4_with_timestamp(
        CLIENT, SERVER, 51_000, 443, 7, 70_160_968, 0, true, &hello,
    );
    let edit = WindowEdit {
        window: Some(32_640),
        scale: None,
        reset: false,
    };
    let series = series_window(
        std::slice::from_ref(&fake),
        PayloadKind::TlsClientHello,
        &bytes,
        u64::MAX,
        edit,
    );
    assert!(!series.split && !series.broken && !series.dropped);
    assert_eq!(windows(&series), [32_640]);
    assert_eq!(counts(&series), [(2, true)]);
    let replaced = series.replaced.as_deref().unwrap();
    let pkt = Packet::parse(replaced).unwrap();
    assert_eq!(pkt.tcp().unwrap().window, 32_640);
    assert_eq!(pkt.payload(), &hello[..]);
    assert!(testutil::checksums_valid(replaced));
    // Без правки окна оригинал не переписывается.
    let series = series_window(
        std::slice::from_ref(&fake),
        PayloadKind::TlsClientHello,
        &bytes,
        u64::MAX,
        WindowEdit::default(),
    );
    assert!(series.replaced.is_none());
}

#[test]
fn syn_gets_the_window_and_a_smaller_scale_factor() {
    // SYN с правкой окна: окно 65535 → 1, множитель 8 → 1; остальные опции на местах.
    let syn = syn_bytes();
    let series = series_window(
        &[],
        PayloadKind::Empty,
        &syn,
        0,
        WindowEdit {
            window: Some(1),
            scale: Some(1),
            reset: false,
        },
    );
    assert!(series.packets.is_empty() && !series.dropped);
    let replaced = series.replaced.as_deref().unwrap();
    let pkt = Packet::parse(replaced).unwrap();
    assert_eq!(replaced.len(), syn.len());
    assert_eq!(pkt.tcp().unwrap().window, 1);
    assert_eq!(desync::tcp_scale(&pkt), Some(1));
    assert_eq!(desync::tcp_mss(&pkt), Some(1460));
    assert_eq!(desync::tcp_tsval(&pkt), Some(7_200_887));
    // Отличие от оригинала — окно (байты 34–35), сумма TCP (36–37) и значение
    // множителя (47: MSS, NOP, затем опция Window Scale).
    let differ: Vec<usize> = (0..syn.len())
        .filter(|&at| syn[at] != replaced[at])
        .collect();
    assert!(
        differ.iter().all(|&at| matches!(at, 34..=37 | 47)),
        "{differ:?}"
    );
    assert!(differ.contains(&47), "множитель переписан");
    assert!(testutil::checksums_valid(replaced));
    // Множитель только уменьшается; без опции Window Scale его правка ничего не меняет.
    let series = series_window(
        &[],
        PayloadKind::Empty,
        &syn,
        0,
        WindowEdit {
            window: None,
            scale: Some(14),
            reset: false,
        },
    );
    assert!(series.replaced.is_none());
    let data = tls_packet(&testutil::client_hello("www.youtube.com", 0), 7);
    let series = series_window(
        &[],
        PayloadKind::TlsClientHello,
        &data,
        0,
        WindowEdit {
            window: None,
            scale: Some(1),
            reset: false,
        },
    );
    assert!(series.replaced.is_none());
}

#[test]
fn split_parts_carry_the_edited_window() {
    // Как в захвате ws-disorder: части разреза идут с окном 1, оригинал отброшен.
    let split = action(ActionKind::Multidisorder, |a| {
        a.args.positions = vec![SplitPos::after(2), SplitPos::after(5)];
    });
    let bytes = tls_packet(&testutil::client_hello("www.youtube.com", 0), 7);
    let series = series_window(
        &[split],
        PayloadKind::TlsClientHello,
        &bytes,
        u64::MAX,
        WindowEdit {
            window: Some(1),
            scale: None,
            reset: false,
        },
    );
    assert!(series.split);
    assert_eq!(seqs(&series), [12, 9, 7]);
    assert_eq!(windows(&series), [1, 1, 1]);
    assert!(series.replaced.is_none());
}

#[test]
fn syndata_in_the_chain_replaces_the_syn() {
    // SYN с данными: уходит вместо SYN клиента столько раз, сколько повторов у
    // воздействия, с `ip_id` оригинала; сам SYN не отправляется.
    let syndata = action(ActionKind::Syndata, |a| a.standard.repeats = 3);
    let syn = syn_bytes();
    let series = series_window(
        std::slice::from_ref(&syndata),
        PayloadKind::Empty,
        &syn,
        u64::MAX,
        WindowEdit::default(),
    );
    assert!(series.dropped && !series.split);
    assert!(series.replaced.is_none());
    assert_eq!(counts(&series), [(3, true)]);
    let pkt = Packet::parse(&series.packets[0].0).unwrap();
    assert_eq!(pkt.tcp().unwrap().flags, 0x02);
    assert_eq!(pkt.payload(), &[0u8; 16]);
    assert_eq!(ip_ids(&series), [0x1234]);
    // Не SYN — воздействия нет; правка окна достаётся и SYN с данными.
    let ack = testutil::tcp_ipv4_flags(CLIENT, SERVER, 51_000, 443, 1001, 5, 0x10, &[]);
    let series = series_window(
        std::slice::from_ref(&syndata),
        PayloadKind::Empty,
        &ack,
        u64::MAX,
        WindowEdit::default(),
    );
    assert!(!series.dropped && series.packets.is_empty());
    let series = series_window(
        std::slice::from_ref(&syndata),
        PayloadKind::Empty,
        &syn,
        u64::MAX,
        WindowEdit {
            window: Some(1),
            scale: Some(1),
            reset: false,
        },
    );
    let pkt = Packet::parse(&series.packets[0].0).unwrap();
    assert_eq!(pkt.tcp().unwrap().window, 1);
    assert_eq!(desync::tcp_scale(&pkt), Some(1));
}

#[test]
fn forged_resets_reverse_the_hello_and_keep_its_ttl_and_id() {
    // Подставные сбросы: заголовки без опций и нагрузки, окно 0, TTL и `ip_id` оригинала.
    let hello = testutil::client_hello("www.youtube.com", 0);
    let bytes = testutil::tcp_ipv4_with_timestamp(
        CLIENT,
        SERVER,
        51_000,
        443,
        7,
        70_160_968,
        284_648_066,
        true,
        &hello,
    );
    let pkt = Packet::parse(&bytes).unwrap();
    let tcp = pkt.tcp().unwrap();
    let mut out = [0u8; 64];

    // RST сервера — в свой стек: адреса, порты и номера меняются местами.
    let len = desync::forged_reset(&pkt, &mut out, true).unwrap();
    assert_eq!(len, 40);
    let reset = Packet::parse(&out[..len]).unwrap();
    assert_eq!((reset.src, reset.dst), (pkt.dst, pkt.src));
    let reversed = reset.tcp().unwrap();
    let ports = |bytes: &[u8]| {
        (
            u16::from_be_bytes([bytes[20], bytes[21]]),
            u16::from_be_bytes([bytes[22], bytes[23]]),
        )
    };
    assert_eq!(ports(&out), (443, 51_000));
    assert_eq!((reversed.seq, reversed.ack), (tcp.ack, tcp.seq));
    assert_eq!(reversed.flags, FLAG_RST);
    assert_eq!(reversed.window, 0);
    assert_eq!(reversed.header_len, 20);
    assert!(reset.payload().is_empty());
    assert_eq!(out[8], bytes[8], "TTL");
    assert_eq!(out[4..6], bytes[4..6], "ip_id");
    assert!(testutil::checksums_valid(&out[..len]));

    // RST+ACK — в провод: адреса, порты и номера как у оригинала.
    let len = desync::forged_reset(&pkt, &mut out, false).unwrap();
    let reset = Packet::parse(&out[..len]).unwrap();
    assert_eq!((reset.src, reset.dst), (pkt.src, pkt.dst));
    let straight = reset.tcp().unwrap();
    assert_eq!(ports(&out), (51_000, 443));
    assert_eq!((straight.seq, straight.ack), (tcp.seq, tcp.ack));
    assert_eq!(straight.flags, FLAG_RST | FLAG_ACK);
    assert_eq!(straight.window, 0);
    assert!(reset.payload().is_empty());
    assert!(testutil::checksums_valid(&out[..len]));

    // Буфера не хватило — сброса нет.
    assert_eq!(desync::forged_reset(&pkt, &mut [], false), None);
}
