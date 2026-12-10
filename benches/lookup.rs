//! Бенчмарки горячего пути: разбор пакета, извлечение SNI, поиск по листам и
//! решение по пакету — первым пакетом потока.
//!
//! Запуск: `cargo bench --bench lookup`.

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use rabz::config::{Action, ActionKind, PayloadKind, PortRange};
use rabz::decide::{Decider, Decision};
use rabz::flow::{ADDR_LEN, FlowTable};
use rabz::lists::{HostList, IpSet};
use rabz::packet::{Packet, tls};
use rabz::strategy::Strategy;
use rabz::testutil;

/// Размер хостлиста из технического задания.
const DOMAINS: usize = 500_000;
const CIDRS: usize = 100_000;
const SAMPLES: usize = 1000;

fn configure() -> Criterion {
    Criterion::default()
        .warm_up_time(Duration::from_millis(500))
        .measurement_time(Duration::from_secs(2))
        .sample_size(50)
}

fn bench(c: &mut Criterion) {
    // --- Разбор пакета и SNI ---
    let hello = testutil::client_hello("www.example.com", 512);
    let v4 = testutil::tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51_000, 443, 7, true, &hello);
    let v6 = testutil::tcp_ipv6(&hello);
    let mut group = c.benchmark_group("packet");
    group.bench_function("parse_ipv4_tcp", |b| {
        b.iter(|| Packet::parse(black_box(&v4)))
    });
    group.bench_function("parse_ipv6_tcp", |b| {
        b.iter(|| Packet::parse(black_box(&v6)))
    });
    group.bench_function("sni_client_hello", |b| {
        b.iter(|| tls::client_hello_sni(black_box(&hello)))
    });
    group.finish();

    // --- Хостлист на 500 000 доменов ---
    let listed = testutil::domains(DOMAINS, 7);
    let hostlist = HostList::from_text(&listed.join("\n"));
    assert_eq!(hostlist.len(), DOMAINS);
    let exact: Vec<String> = (0..SAMPLES)
        .map(|k| listed[k * DOMAINS / SAMPLES].clone())
        .collect();
    let subdomain: Vec<String> = exact.iter().map(|name| format!("www.{name}")).collect();
    let absent: Vec<String> = exact.iter().map(|name| format!("absent-{name}")).collect();
    let mut group = c.benchmark_group("hostlist");
    for (label, names) in [
        ("hit-exact", &exact),
        ("hit-subdomain", &subdomain),
        ("miss", &absent),
    ] {
        group.bench_with_input(BenchmarkId::new("500k", label), names, |b, names| {
            let mut k = 0;
            b.iter(|| {
                let found = hostlist.contains_ignore_ascii_case(names[k].as_bytes());
                k = (k + 1) % names.len();
                found
            })
        });
    }
    group.finish();

    // --- Ипсет на 100 000 подсетей ---
    let text = testutil::cidrs_v4(CIDRS, 11);
    let ipset = IpSet::from_text(&text);
    assert_eq!(ipset.len(), CIDRS);
    let inside: Vec<IpAddr> = text
        .lines()
        .take(SAMPLES)
        .map(|line| {
            let net: Ipv4Addr = line.split('/').next().unwrap().parse().unwrap();
            let o = net.octets();
            IpAddr::from([o[0], o[1], o[2], 77])
        })
        .collect();
    let mut rng = testutil::Rng::new(5);
    let outside: Vec<IpAddr> = (0..SAMPLES)
        .map(|_| IpAddr::from(Ipv4Addr::from(rng.next_u32())))
        .filter(|ip| !ipset.contains(*ip))
        .take(SAMPLES)
        .collect();
    let mut group = c.benchmark_group("ipset");
    for (label, ips) in [("hit", &inside), ("miss", &outside)] {
        group.bench_with_input(BenchmarkId::new("100k-cidr", label), ips, |b, ips| {
            let mut k = 0;
            b.iter(|| {
                let found = ipset.contains(ips[k]);
                k = (k + 1) % ips.len();
                found
            })
        });
    }
    group.finish();

    // --- Решение по пакету целиком ---
    let hostlist = HostList::from_text(&listed.join("\n"));
    let hellos: Vec<Vec<u8>> = exact
        .iter()
        .take(500)
        .map(|name| testutil::client_hello(name, 512))
        .collect();
    // У каждого пакета свой порт источника: так каждое решение — первое для потока.
    let packets: Vec<Vec<u8>> = hellos
        .iter()
        .enumerate()
        .map(|(i, hello)| {
            testutil::tcp_ipv4(
                [10, 0, 0, 2],
                [1, 2, 3, 4],
                51_000 + i as u16,
                443,
                7,
                true,
                hello,
            )
        })
        .collect();
    assert!(packets.iter().all(|pkt| testutil::checksums_valid(pkt)));
    let strategy = Strategy::from_options(
        "bench",
        Some(HostList::from_text(&listed.join("\n"))),
        Some(IpSet::from_text(&text)),
        vec![PortRange::single(443)],
        false,
        vec![PortRange::single(443)],
        vec![Action::new(ActionKind::Fake)],
    );

    let mut group = c.benchmark_group("decide");
    // Только поиск: разбор + SNI + хостлист.
    group.bench_function("clienthello_lookup", |b| {
        let mut k = 0;
        b.iter(|| {
            let pkt = Packet::parse(black_box(&packets[k])).expect("корректный пакет");
            let sni = tls::client_hello_sni(pkt.payload()).expect("есть SNI");
            let hit = hostlist.contains_ignore_ascii_case(sni);
            k = (k + 1) % packets.len();
            hit
        })
    });
    // Полное решение: разбор, поток, SNI, отбор профиля — цена первого пакета соединения.
    group.bench_function("clienthello_first_packet", |b| {
        let mut decider = Decider::new(Arc::new(strategy.clone()), None);
        let mut flows = FlowTable::new(12);
        let mut k = 0;
        b.iter(|| {
            let pkt = Packet::parse(black_box(&packets[k])).expect("корректный пакет");
            let step = decider.handle(&mut flows, &pkt, [0; ADDR_LEN], true, false, 1);
            k = (k + 1) % packets.len();
            matches!(
                step.action,
                Decision::Chain {
                    profile: 0,
                    kind: PayloadKind::TlsClientHello,
                    udp: false,
                    mss: None,
                    ..
                }
            )
        })
    });
    // Решение по датаграмме QUIC Initial: расшифровка, сборка кадров, SNI, ипсет.
    group.bench_function("quic_initial_first_packet", |b| {
        let dcid = [0x11u8; 8];
        let hello = testutil::client_hello("www.example.com", 0);
        let frames = testutil::crypto_frame(0, &hello[5..]);
        let datagram = testutil::quic_initial(1, &dcid, 0, &frames, 1200);
        let quic: Vec<Vec<u8>> = inside
            .iter()
            .take(500)
            .map(|ip| match ip {
                IpAddr::V4(a) => {
                    testutil::udp_ipv4([10, 0, 0, 2], a.octets(), 5000, 443, &datagram)
                }
                IpAddr::V6(_) => unreachable!(),
            })
            .collect();
        let mut decider = Decider::new(Arc::new(strategy.clone()), None);
        let mut flows = FlowTable::new(12);
        let mut k = 0;
        b.iter(|| {
            let pkt = Packet::parse(black_box(&quic[k])).expect("корректная датаграмма");
            let step = decider.handle(&mut flows, &pkt, [0; ADDR_LEN], true, false, 1);
            k = (k + 1) % quic.len();
            matches!(
                step.action,
                Decision::Chain {
                    profile: 1,
                    kind: PayloadKind::QuicInitial,
                    udp: true,
                    mss: None,
                    ..
                }
            )
        })
    });
    group.finish();
}

criterion_group! {
    name = benches;
    config = configure();
    targets = bench
}
criterion_main!(benches);
