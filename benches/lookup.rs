//! Бенчмарки горячего пути: разбор пакета, извлечение SNI, поиск по листам и
//! решение по пакету — с кэшем вердиктов и без.
//!
//! Запуск: `cargo bench --bench lookup`.

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use rabz::decide::{Action, Decider};
use rabz::lists::{HostList, IpSet, Lists};
use rabz::packet::{Packet, tls};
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
    let lists = Lists::new(
        HostList::from_text(&listed.join("\n")),
        IpSet::from_text(&text),
    );
    let hellos: Vec<Vec<u8>> = exact
        .iter()
        .take(500)
        .map(|name| testutil::client_hello(name, 512))
        .collect();
    let packets: Vec<Vec<u8>> = hellos
        .iter()
        .map(|hello| testutil::tcp_ipv4([10, 0, 0, 2], [1, 2, 3, 4], 51_000, 443, 7, true, hello))
        .collect();
    assert!(packets.iter().all(|pkt| testutil::checksums_valid(pkt)));

    let mut group = c.benchmark_group("decide");
    // Без кэша: разбор + SNI + поиск по листу — то, что платит первый пакет имени.
    group.bench_function("clienthello_uncached", |b| {
        let mut k = 0;
        b.iter(|| {
            let pkt = Packet::parse(black_box(&packets[k])).expect("корректный пакет");
            let sni = tls::client_hello_sni(pkt.payload()).expect("есть SNI");
            let hit = lists.hostlist.contains_ignore_ascii_case(sni);
            k = (k + 1) % packets.len();
            hit
        })
    });
    // С прогретым локальным кэшем: повторные соединения к тому же имени.
    group.bench_function("clienthello_cache_hit", |b| {
        let mut decider = Decider::new(&lists, false, false, 12);
        for pkt in &packets {
            decider.decide(&Packet::parse(pkt).unwrap(), false);
        }
        assert_eq!(decider.cache.hits_misses().1, packets.len() as u64);
        let mut k = 0;
        b.iter(|| {
            let pkt = Packet::parse(black_box(&packets[k])).expect("корректный пакет");
            let hit = decider.decide(&pkt, false) == (Action::Desync { quic: false });
            k = (k + 1) % packets.len();
            hit
        })
    });
    // Ипсет через решение: QUIC Initial на адрес из списка, с прогретым кэшем.
    group.bench_function("quic_initial_ipset_cache_hit", |b| {
        let mut datagram = vec![0xC0, 0, 0, 0, 1];
        datagram.extend_from_slice(&[0x11; 40]);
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
        let mut decider = Decider::new(&lists, false, true, 12);
        for pkt in &quic {
            decider.decide(&Packet::parse(pkt).unwrap(), false);
        }
        let mut k = 0;
        b.iter(|| {
            let pkt = Packet::parse(black_box(&quic[k])).expect("корректный пакет");
            let hit = decider.decide(&pkt, false) == (Action::Desync { quic: true });
            k = (k + 1) % quic.len();
            hit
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
