//! Проверки частей движка на целых объектах: ипсет против наивного перебора,
//! правила хостлиста, воздействия на готовых пакетах, разбор пачки пакетов.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rabz::config::DesyncConfig;
use rabz::desync::{self, IpIdMode, MAX_SPLIT_PARTS, tcp_tsval};
use rabz::flow::L7;
use rabz::lists::{HostList, IpSet, Lists};
use rabz::packet::{self, L4, Packet, TCP_PSH};
use rabz::testutil;

/// Наивная проверка: адрес подходит, если лежит в какой-нибудь подсети списка.
fn naive_contains(cidrs: &[String], ip: IpAddr) -> bool {
    cidrs.iter().any(|line| {
        let (addr, prefix) = line.split_once('/').unwrap_or((line, ""));
        let addr: IpAddr = addr.parse().unwrap();
        match (addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let bits = u32::from(prefix.parse::<u8>().unwrap_or(32));
                let mask = if bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - bits)
                };
                net.to_bits() & mask == ip.to_bits() & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let bits = u32::from(prefix.parse::<u8>().unwrap_or(128));
                let mask = if bits == 0 {
                    0
                } else {
                    u128::MAX << (128 - bits)
                };
                net.to_bits() & mask == ip.to_bits() & mask
            }
            _ => false,
        }
    })
}

#[test]
fn ipset_matches_naive_lookup_on_random_subnets() {
    let mut rng = testutil::Rng::new(11);
    // Подсети разной длины, включая крайние /1 и /32, плюс одиночные адреса.
    let cidrs: Vec<String> = (0..4000)
        .map(|i| {
            let prefix =
                [1u8, 7, 8, 12, 16, 20, 24, 28, 30, 31, 32][(rng.next_u32() % 11) as usize];
            let mask = u32::MAX << (32 - u32::from(prefix));
            let net = Ipv4Addr::from(rng.next_u32() & mask);
            if i % 7 == 0 {
                format!("{net}")
            } else {
                format!("{net}/{prefix}")
            }
        })
        .collect();
    let ipset = IpSet::from_text(&cidrs.join("\n"));
    assert_eq!(ipset.skipped, 0);
    assert_eq!(ipset.len(), cidrs.len());

    // Случайные адреса и адреса из самих подсетей.
    let mut probes: Vec<IpAddr> = (0..200_000)
        .map(|_| IpAddr::from(Ipv4Addr::from(rng.next_u32())))
        .collect();
    for line in &cidrs {
        let net: Ipv4Addr = line.split('/').next().unwrap().parse().unwrap();
        let o = net.octets();
        probes.push(IpAddr::from([o[0], o[1], o[2], o[3] ^ 0x5A]));
    }
    let hits = probes.iter().filter(|ip| ipset.contains(**ip)).count();
    assert!(hits > 100, "слишком мало попаданий: {hits}");
    for ip in &probes {
        assert_eq!(
            ipset.contains(*ip),
            naive_contains(&cidrs, *ip),
            "адрес {ip}"
        );
    }
}

#[test]
fn ipset_matches_naive_lookup_on_ipv6() {
    let mut rng = testutil::Rng::new(23);
    let cidrs: Vec<String> = (0..2000)
        .map(|i| {
            let prefix = [16u8, 32, 48, 64, 96, 128][(rng.next_u32() % 6) as usize];
            let mask = u128::MAX << (128 - u32::from(prefix));
            let value = ((rng.next_u64() as u128) << 64) | rng.next_u64() as u128;
            let net = Ipv6Addr::from(value & mask);
            if i % 5 == 0 {
                format!("{net}")
            } else {
                format!("{net}/{prefix}")
            }
        })
        .collect();
    let ipset = IpSet::from_text(&cidrs.join("\n"));
    assert_eq!(ipset.skipped, 0);
    let mut probes: Vec<IpAddr> = (0..50_000)
        .map(|_| {
            let value = ((rng.next_u64() as u128) << 64) | rng.next_u64() as u128;
            IpAddr::V6(Ipv6Addr::from(value))
        })
        .collect();
    for line in &cidrs {
        let net: Ipv6Addr = line.split('/').next().unwrap().parse().unwrap();
        let mut octets = net.octets();
        octets[15] ^= 0x5A;
        probes.push(IpAddr::V6(Ipv6Addr::from(octets)));
    }
    for ip in &probes {
        assert_eq!(
            ipset.contains(*ip),
            naive_contains(&cidrs, *ip),
            "адрес {ip}"
        );
    }
}

#[test]
fn ipset_covers_whole_address_space_and_boundaries() {
    let everything = IpSet::from_text("0.0.0.0/0\n");
    assert!(everything.contains(IpAddr::from([0, 0, 0, 0])));
    assert!(everything.contains(IpAddr::from([255, 255, 255, 255])));
    assert!(everything.contains(IpAddr::from([1, 2, 3, 4])));

    // Соседние /16 одной записи не образуют, но проверяются каждая сама.
    let lines: Vec<String> = (0..=255).map(|b| format!("10.{b}.0.0/16")).collect();
    let block = IpSet::from_text(&lines.join("\n"));
    assert!(block.contains(IpAddr::from([10, 200, 1, 1])));
    assert!(!block.contains(IpAddr::from([11, 0, 0, 0])));
    assert!(!block.contains(IpAddr::from([9, 255, 255, 255])));

    // Запись 1.2.3.4/24 — это подсеть 1.2.3.0/24.
    let one = IpSet::from_text("1.2.3.4/24\n");
    assert!(one.contains(IpAddr::from([1, 2, 3, 200])));
    assert!(!one.contains(IpAddr::from([1, 2, 4, 0])));

    // Два соседних /24 склеиваются в непрерывный интервал.
    let pair = IpSet::from_text("200.0.0.0/24\n200.0.1.0/24\n");
    assert!(pair.contains(IpAddr::from([200, 0, 1, 255])));
    assert!(!pair.contains(IpAddr::from([200, 0, 2, 0])));
}

#[test]
fn ipset_distinguishes_address_families() {
    let ipset = IpSet::from_text("1.2.3.0/24\n2001:db8::/32\n");
    assert!(ipset.contains("2001:db8::1".parse().unwrap()));
    assert!(!ipset.contains("2001:db9::1".parse().unwrap()));
    assert!(!ipset.contains("::1".parse().unwrap()));
    // Адрес вида `::ffff:1.2.3.4` — это IPv4.
    let mapped: Ipv6Addr = "::ffff:1.2.3.5".parse().unwrap();
    assert!(ipset.contains(IpAddr::V6(mapped)));
}

#[test]
fn ipset_reports_unreadable_lines() {
    let ipset = IpSet::from_text("# comment\n1.2.3.0/24\nnot-an-address\n10.0.0.1/33\n\n");
    assert_eq!(ipset.len(), 1);
    assert_eq!(ipset.skipped, 2);
}

#[test]
fn hostlist_follows_zapret_rules() {
    // Те же правила, что в `hostlist.c` движка zapret.
    let list = HostList::from_text(
        "# hash comment\n\
         ; semicolon comment\n\
         / slash comment\n\
         example.com\n\
         ^strict.example.org\n\
         0.0.0.0 ads.example.net\n\
         WwW.Upper.Case.COM.\n",
    );
    assert_eq!(list.len(), 4);
    assert_eq!(list.skipped, 0);

    let has = |name: &str| list.contains_ignore_ascii_case(name.as_bytes());
    // Запись без `^` — сам домен и все поддомены.
    assert!(has("example.com"));
    assert!(has("www.example.com"));
    assert!(has("a.b.example.com"));
    // Подстрока — не совпадение: другая метка.
    assert!(!has("notexample.com"));
    // Запись не подходит имени, которое короче её.
    assert!(!has("com"));
    // Запись с `^` — строгое совпадение: только само имя, без поддоменов.
    assert!(has("strict.example.org"));
    assert!(!has("www.strict.example.org"));
    assert!(!has("example.org"));
    // Одно и то же имя с `^` и без ведёт себя как без `^`.
    let both = HostList::from_text("^both.example\nboth.example\n");
    assert!(both.contains_ignore_ascii_case(b"x.both.example"));
    assert!(both.contains_ignore_ascii_case(b"both.example"));
    // Формат hosts: берётся последнее слово.
    assert!(has("ads.example.net"));
    assert!(!has("0.0.0.0"));
    // Регистр и точка в конце не мешают.
    assert!(has("WwW.Upper.Case.COM"));
    assert!(has("x.WWW.UPPER.CASE.COM."));
    // А родительское имя записью-поддоменом не покрывается.
    assert!(!has("upper.case.com"));
    assert!(!has("other.net"));
}

#[test]
fn hostlist_skips_malformed_entries() {
    // Записи с `*.` zapret не понимает — здесь они тоже отбрасываются.
    let list = HostList::from_text("a..b\n*.\nwith/slash\n*.wild.org\ntrailing.\n");
    assert_eq!(list.skipped, 4);
    assert_eq!(list.len(), 1);
    assert!(list.contains_ignore_ascii_case(b"trailing"));
    assert!(!list.contains_ignore_ascii_case(b"x.wild.org"));
}

#[test]
fn client_hello_packet_is_matched_by_lists() {
    let lists = Lists::new(
        HostList::from_text("example.com\n"),
        IpSet::from_text("1.2.3.0/24\n"),
    );
    let hello = testutil::client_hello("www.example.com", 512);
    let bytes = testutil::tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51_000, 443, 7, true, &hello);
    let pkt = Packet::parse(&bytes).unwrap();
    let sni = packet::tls::client_hello_sni(pkt.payload()).unwrap();
    assert_eq!(sni, b"www.example.com");
    assert!(lists.hostlist.contains_ignore_ascii_case(sni));
    assert!(lists.ipset.contains(pkt.dst));
    assert!(!lists.ipset.contains(pkt.src));
}

#[test]
fn fake_from_a_file_keeps_ttl_and_shifts_the_timestamp() {
    // Как в захвате zapret: фейк из файла, TTL исходный, TSval сдвинут назад на 600000.
    let blob = testutil::client_hello("www.google.com", 0);
    let cfg = DesyncConfig {
        fake_blobs: vec![blob.clone()],
        fake_repeats: 8,
        fake_ttl: None,
        fooling_ts: true,
        ip_id: IpIdMode::Zero,
        ..DesyncConfig::default()
    };
    let hello = testutil::client_hello("www.youtube.com", 1200);
    let bytes = testutil::tcp_ipv4_with_timestamp(
        [10, 0, 0, 2],
        [1, 2, 3, 4],
        51_000,
        443,
        7,
        70_160_968,
        0,
        true,
        &hello,
    );
    let pkt = Packet::parse(&bytes).unwrap();
    let mut out = [0u8; 2048];
    let rewrite = desync::fake(&pkt, &cfg, Some(&cfg.fake_blobs[0]), Some(0));
    let result = desync::rewrite(&pkt, &mut out, rewrite).unwrap();
    let fake = &out[..result.len];
    let parsed = Packet::parse(fake).unwrap();
    assert_eq!(parsed.payload(), &blob[..]);
    assert_eq!(fake[8], bytes[8], "TTL фейка равен TTL запроса");
    assert_eq!(
        parsed.tcp().unwrap().seq,
        7,
        "номер последовательности исходный"
    );
    assert_eq!(
        tcp_tsval(&parsed),
        Some(70_160_968u32.wrapping_sub(600_000))
    );
    assert_eq!(&fake[4..6], &0u16.to_be_bytes(), "ip_id обнулён");
    assert_eq!(
        result.checksums,
        desync::Checksums {
            ip: Some(true),
            tcp: Some(true),
            udp: None
        }
    );
    assert!(testutil::checksums_valid(fake));
}

#[test]
fn fakes_need_a_timestamp_when_fooled_by_it() {
    let cfg = DesyncConfig {
        fooling_ts: true,
        ..DesyncConfig::default()
    };
    let hello = testutil::client_hello("www.youtube.com", 512);
    let plain = testutil::tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51_000, 443, 7, true, &hello);
    let without = Packet::parse(&plain).unwrap();
    let stamped = testutil::tcp_ipv4_with_timestamp(
        [10, 0, 0, 2],
        [1, 2, 3, 4],
        51_000,
        443,
        7,
        1,
        0,
        true,
        &hello,
    );
    let with = Packet::parse(&stamped).unwrap();
    assert!(!desync::fakes_possible(&cfg, &without));
    assert!(desync::fakes_possible(&cfg, &with));
    assert!(desync::fakes_possible(&DesyncConfig::default(), &without));
}

#[test]
fn fakes_go_per_file_in_order() {
    let cfg = DesyncConfig {
        fake_blobs: vec![vec![1], vec![2, 2]],
        fake_repeats: 3,
        ..DesyncConfig::default()
    };
    let got: Vec<Vec<u8>> = desync::fake_sources(&cfg)
        .map(|blob| blob.expect("из файла").to_vec())
        .collect();
    assert_eq!(got, vec![vec![1], vec![2, 2]]);
    assert!(desync::fake_sources(&DesyncConfig::default()).eq(std::iter::once(None)));
}

#[test]
fn fake_copy_of_the_request_keeps_low_ttl_behaviour() {
    // Фейк-копия запроса по умолчанию: TTL 7, номер и таймштамп не тронуты.
    let cfg = DesyncConfig::default();
    let hello = testutil::client_hello("www.youtube.com", 512);
    let bytes = testutil::tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51_000, 443, 7, true, &hello);
    let pkt = Packet::parse(&bytes).unwrap();
    let mut out = [0u8; 2048];
    let result = desync::rewrite(&pkt, &mut out, desync::fake(&pkt, &cfg, None, None)).unwrap();
    let fake = &out[..result.len];
    assert_eq!(fake[8], 7);
    assert_eq!(bytes[8], 64, "оригинал не тронут");
    assert_eq!(fake.len(), bytes.len());
    // Сегмент не менялся — его сумма и её флаг остаются исходными.
    assert_eq!(result.checksums.tcp, None);
    assert!(testutil::checksums_valid(fake));
}

#[test]
fn truncated_fake_with_sequence_offset_recomputes_transport_checksum() {
    let cfg = DesyncConfig {
        fake_ttl: Some(3),
        fake_seq_offset: 12345,
        fake_len: 64,
        ..DesyncConfig::default()
    };
    let hello = testutil::client_hello("www.youtube.com", 1200);
    let bytes = testutil::tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51_000, 443, 7, true, &hello);
    let pkt = Packet::parse(&bytes).unwrap();
    assert!(pkt.payload().len() > 64);
    let mut out = [0u8; 2048];
    let result = desync::rewrite(&pkt, &mut out, desync::fake(&pkt, &cfg, None, None)).unwrap();
    let fake = &out[..result.len];
    let parsed = Packet::parse(fake).unwrap();
    assert_eq!(parsed.payload(), &pkt.payload()[..64]);
    assert_eq!(parsed.tcp().unwrap().seq, 7u32.wrapping_add(12345));
    assert_eq!(fake[8], 3);
    assert_eq!(result.checksums.tcp, Some(true));
    assert!(testutil::checksums_valid(fake));

    // То же для UDP: номер последовательности к нему не относится.
    let datagram = [vec![0xC0, 0, 0, 0, 1], vec![0x33; 100]].concat();
    let bytes = testutil::udp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 5000, 443, &datagram);
    let pkt = Packet::parse(&bytes).unwrap();
    let result = desync::rewrite(&pkt, &mut out, desync::fake(&pkt, &cfg, None, None)).unwrap();
    let fake = &out[..result.len];
    let parsed = Packet::parse(fake).unwrap();
    assert_eq!(parsed.l4, L4::Udp);
    assert_eq!(parsed.payload(), &datagram[..64]);
    assert_eq!(result.checksums.udp, Some(true));
    assert!(testutil::checksums_valid(fake));
}

#[test]
fn fake_over_ipv6_sets_hop_limit_without_ip_checksum() {
    let cfg = DesyncConfig {
        fake_ttl: Some(3),
        ..DesyncConfig::default()
    };
    let hello = testutil::client_hello("www.youtube.com", 512);
    let bytes = testutil::tcp_ipv6(&hello);
    let pkt = Packet::parse(&bytes).unwrap();
    let mut out = [0u8; 2048];
    let result = desync::rewrite(&pkt, &mut out, desync::fake(&pkt, &cfg, None, None)).unwrap();
    let fake = &out[..result.len];
    assert_eq!(fake[7], 3);
    assert_eq!(result.checksums.ip, None);
    assert!(testutil::checksums_valid(fake));
    // Поля ip_id в IPv6 нет.
    assert_eq!(desync::generated_ip_id(IpIdMode::Zero, &pkt, 0), None);
}

#[test]
fn multisplit_matches_the_captured_zapret_layout() {
    // Перекрытие 5 на шаблоне из 4 байт: шаблон зацикливается.
    let cfg = DesyncConfig {
        split_positions: vec![1],
        split_overlap: DesyncConfig::overlap_from(&[0xAA, 0xBB, 0xCC, 0xDD], 5),
        ..DesyncConfig::default()
    };
    let hello = testutil::client_hello("www.youtube.com", 512);
    let bytes = testutil::tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51_000, 443, 1000, true, &hello);
    let pkt = Packet::parse(&bytes).unwrap();
    let mut parts = [desync::Rewrite::default(); MAX_SPLIT_PARTS];
    let count = desync::multisplit(&pkt, &cfg, L7::Unknown, None, &mut parts).unwrap();
    assert_eq!(count, 2);
    let (mut a, mut b) = ([0u8; 2048], [0u8; 2048]);
    let first = desync::rewrite(&pkt, &mut a, parts[0]).unwrap();
    let second = desync::rewrite(&pkt, &mut b, parts[1]).unwrap();
    let (one, two) = (&a[..first.len], &b[..second.len]);
    let (p1, p2) = (Packet::parse(one).unwrap(), Packet::parse(two).unwrap());

    // Первая часть: перекрытие + первый байт запроса, номер сдвинут назад на перекрытие.
    assert_eq!(p1.payload(), &[0xAA, 0xBB, 0xCC, 0xDD, 0xAA, hello[0]]);
    assert_eq!(p1.tcp().unwrap().seq, 1000 - 5);
    // Вторая: остаток запроса сразу за первым байтом.
    assert_eq!(p2.payload(), &hello[1..]);
    assert_eq!(p2.tcp().unwrap().seq, 1001);
    // Флаги и TTL у обеих частей исходные.
    assert_eq!(p1.tcp().unwrap().flags & TCP_PSH, TCP_PSH);
    assert_eq!(p2.tcp().unwrap().flags & TCP_PSH, TCP_PSH);
    assert_eq!((one[8], two[8]), (bytes[8], bytes[8]));
    assert_eq!(
        second.checksums,
        desync::Checksums {
            ip: Some(true),
            tcp: Some(true),
            udp: None
        }
    );
    assert!(testutil::checksums_valid(one));
    assert!(testutil::checksums_valid(two));
}

#[test]
fn multisplit_positions_are_sorted_and_bounded() {
    let hello = testutil::client_hello("www.youtube.com", 1200);
    let bytes = testutil::tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51_000, 443, 7, true, &hello);
    let pkt = Packet::parse(&bytes).unwrap();
    let cfg = DesyncConfig {
        split_positions: vec![600, 5, 0, 5, 100_000],
        ..DesyncConfig::default()
    };
    let mut parts = [desync::Rewrite::default(); MAX_SPLIT_PARTS];
    let count = desync::multisplit(&pkt, &cfg, L7::Unknown, None, &mut parts).unwrap();
    assert_eq!(count, 3);
    let mut buffer = [0u8; 2048];
    let mut reassembled = Vec::new();
    for (index, part) in parts[..count].iter().enumerate() {
        let result = desync::rewrite(&pkt, &mut buffer, *part).unwrap();
        let parsed = Packet::parse(&buffer[..result.len]).unwrap();
        assert_eq!(
            parsed.tcp().unwrap().seq,
            7 + [0usize, 5, 600][index] as u32
        );
        reassembled.extend_from_slice(parsed.payload());
        assert!(testutil::checksums_valid(&buffer[..result.len]));
    }
    assert_eq!(reassembled, pkt.payload());

    // Нет ни одной допустимой позиции — разреза нет.
    let none = DesyncConfig {
        split_positions: vec![0, 100_000],
        ..DesyncConfig::default()
    };
    assert!(desync::multisplit(&pkt, &none, L7::Unknown, None, &mut parts).is_none());
}

#[test]
fn overlap_is_cancelled_when_it_would_not_fit_the_mtu() {
    let hello = testutil::client_hello("www.youtube.com", 512);
    let bytes = testutil::tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51_000, 443, 7, true, &hello);
    let pkt = Packet::parse(&bytes).unwrap();
    let tight = DesyncConfig {
        split_positions: vec![1],
        split_overlap: vec![0xEE; 1480],
        mtu: 1500,
        ..DesyncConfig::default()
    };
    let mut parts = [desync::Rewrite::default(); MAX_SPLIT_PARTS];
    let count = desync::multisplit(&pkt, &tight, L7::Unknown, None, &mut parts).unwrap();
    assert_eq!(count, 2);
    // Заголовки 40 + перекрытие 1480 + 1 байт = 1521 > 1500: перекрытие отменено.
    assert!(parts[0].prefix.is_empty());
    assert_eq!(parts[0].seq, Some(7));

    // При большем MTU перекрытие остаётся.
    let roomy = DesyncConfig {
        mtu: 1600,
        ..tight.clone()
    };
    let count = desync::multisplit(&pkt, &roomy, L7::Unknown, None, &mut parts).unwrap();
    assert_eq!(count, 2);
    assert_eq!(parts[0].prefix.len(), 1480);
    assert_eq!(parts[0].seq, Some(7u32.wrapping_sub(1480)));
}

#[test]
fn generated_ip_id_counts_from_the_original() {
    let bytes = testutil::tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51_000, 443, 7, true, &[0x16]);
    let pkt = Packet::parse(&bytes).unwrap();
    assert_eq!(
        desync::generated_ip_id(IpIdMode::Seq, &pkt, 0),
        Some(0x1235)
    );
    assert_eq!(
        desync::generated_ip_id(IpIdMode::Seq, &pkt, 2),
        Some(0x1237)
    );
    assert_eq!(desync::generated_ip_id(IpIdMode::Zero, &pkt, 2), Some(0));
}

#[test]
fn ip_id_and_timestamp_edits_reach_the_wire_format() {
    let hello = testutil::client_hello("www.youtube.com", 512);
    let bytes = testutil::tcp_ipv4_with_timestamp(
        [10, 0, 0, 2],
        [1, 2, 3, 4],
        51_000,
        443,
        7,
        1000,
        0,
        true,
        &hello,
    );
    let pkt = Packet::parse(&bytes).unwrap();
    let mut out = [0u8; 2048];
    let edit = desync::Rewrite {
        ip_id: Some(0),
        ..Default::default()
    };
    let result = desync::rewrite(&pkt, &mut out, edit).unwrap();
    let copy = &out[..result.len];
    assert_eq!(&copy[4..6], &0u16.to_be_bytes());
    assert_eq!(result.checksums.ip, Some(true));
    assert_eq!(result.checksums.tcp, None, "сегмент не менялся");
    assert!(testutil::checksums_valid(copy));

    let edit = desync::Rewrite {
        tsval: Some(5),
        ..Default::default()
    };
    let result = desync::rewrite(&pkt, &mut out, edit).unwrap();
    assert_eq!(
        tcp_tsval(&Packet::parse(&out[..result.len]).unwrap()),
        Some(5)
    );
    assert_eq!(result.checksums.tcp, Some(true));
    assert!(testutil::checksums_valid(&out[..result.len]));

    // Без опции Timestamps запрос TSval ничего не меняет.
    let unstamp = testutil::tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51_000, 443, 7, true, &hello);
    let plain = Packet::parse(&unstamp).unwrap();
    let result = desync::rewrite(&plain, &mut out, edit).unwrap();
    assert_eq!(result.checksums.tcp, None);
}

#[test]
fn rewrite_refuses_a_buffer_that_is_too_small() {
    let hello = testutil::client_hello("www.youtube.com", 512);
    let bytes = testutil::tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51_000, 443, 7, true, &hello);
    let pkt = Packet::parse(&bytes).unwrap();
    let mut small = [0u8; 16];
    let cfg = DesyncConfig::default();
    let rewrite = desync::fake(&pkt, &cfg, None, None);
    assert!(desync::rewrite(&pkt, &mut small, rewrite).is_none());
}

#[test]
fn batch_of_packed_packets_is_split_by_ip_length() {
    let one = testutil::tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51_000, 443, 7, true, &[1; 30]);
    let two = testutil::tcp_ipv6(&[2; 40]);
    let three = testutil::udp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 5000, 443, &[3; 10]);
    let mut batch = Vec::new();
    for pkt in [&one, &two, &three] {
        batch.extend_from_slice(pkt);
    }
    // Так воркер режет буфер приёма на пакеты.
    let mut offset = 0;
    let mut sizes = Vec::new();
    while let Some(len) =
        packet::ip_total_len(&batch[offset..]).filter(|len| offset + len <= batch.len())
    {
        assert!(
            Packet::parse(&batch[offset..offset + len]).is_some(),
            "пакет не разбирается"
        );
        sizes.push(len);
        offset += len;
    }
    assert_eq!(offset, batch.len());
    assert_eq!(sizes, [one.len(), two.len(), three.len()]);
    assert_eq!(batch[one.len()..one.len() + two.len()], two[..]);
}
