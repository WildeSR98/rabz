use super::*;
use crate::config::{Action, ActionKind, PayloadFilter, PortRange, Range};
use crate::lists::{AutoList, HostList, IpSet};
use crate::strategy::{L7Filter, Profile, Proto, Strategy};
use crate::testutil;
use std::sync::Arc;

const CLIENT: [u8; 4] = [10, 0, 0, 2];
const GOOGLE: [u8; 4] = [142, 251, 1, 1];
const ELSEWHERE: [u8; 4] = [5, 6, 7, 8];
const ADDR: [u8; ADDR_LEN] = [0; ADDR_LEN];

use PayloadKind::{
    Dht as DHT, Discord, Empty, HttpRequest as HTTP, QuicInitial as QUIC, Stun as STUN,
    TlsClientHello as TLS, Unknown, Wireguard as WIREGUARD,
};

fn profile(
    name: &str,
    proto: Proto,
    ports: &[u16],
    hostlist: Option<&str>,
    ipset: Option<&str>,
    actions: Vec<Action>,
) -> Profile {
    Profile {
        name: name.to_owned(),
        proto,
        l3: None,
        ports: ports.iter().map(|port| PortRange::single(*port)).collect(),
        l7: Vec::new(),
        hostlist: hostlist.map(|text| Arc::new(HostList::from_text(text))),
        hostlist_exclude: None,
        ipset: ipset.map(|text| Arc::new(IpSet::from_text(text))),
        ipset_exclude: None,
        actions,
        autolist: false,
        sources: Default::default(),
    }
}

/// Цепочка воздействий по видам — с аргументами по умолчанию.
fn kinds(kinds: &[ActionKind]) -> Vec<Action> {
    kinds.iter().map(|&kind| Action::new(kind)).collect()
}

/// Воздействие с правкой аргументов.
fn tuned(kind: ActionKind, edit: impl FnOnce(&mut Action)) -> Action {
    let mut action = Action::new(kind);
    edit(&mut action);
    action
}

fn range(text: &str) -> Range {
    Range::parse(text).unwrap()
}

fn strategy(profiles: Vec<Profile>) -> Strategy {
    Strategy {
        name: "тест".to_owned(),
        profiles,
        autolist_file: None,
        lists_dir: Default::default(),
        update: Default::default(),
        detector: crate::strategy::DetectorConfig::default(),
        ipcache_lifetime: None,
    }
}

fn harness<'a>(strategy: &Strategy, autolist: Option<&'a AutoList>) -> (Decider<'a>, FlowTable) {
    (
        Decider::new(Arc::new(strategy.clone()), autolist),
        FlowTable::new(8),
    )
}

fn send(
    decider: &mut Decider<'_>,
    flows: &mut FlowTable,
    bytes: &[u8],
    outbound: bool,
    now: u64,
) -> Step {
    let pkt = Packet::parse(bytes).expect("корректный пакет");
    decider.handle(flows, &pkt, ADDR, outbound, false, now)
}

/// Профиль и вид нагрузки — если пакету назначена цепочка воздействий.
fn hit(step: &Step) -> Option<(usize, PayloadKind)> {
    match step.action {
        Decision::Chain { profile, kind, .. } => Some((profile, kind)),
        _ => None,
    }
}

/// Маска воздействий цепочки, назначенных текущему пакету.
fn active(step: &Step) -> u64 {
    match step.action {
        Decision::Chain { active, .. } => active,
        _ => 0,
    }
}

fn tcp(sport: u16, dport: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    testutil::tcp_ipv4(CLIENT, GOOGLE, sport, dport, seq, true, payload)
}

fn tcp_to(server: [u8; 4], sport: u16, dport: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    testutil::tcp_ipv4(CLIENT, server, sport, dport, seq, true, payload)
}

fn client_hello(sni: &str) -> Vec<u8> {
    testutil::client_hello(sni, 0)
}

fn quic_datagram(handshake: &[u8], pn: u64, pad_to: usize) -> Vec<u8> {
    let frames = testutil::crypto_frame(0, handshake);
    testutil::udp_ipv4(
        CLIENT,
        GOOGLE,
        5000,
        443,
        &testutil::quic_initial(1, &[0x11; 8], pn, &frames, pad_to),
    )
}

#[test]
fn first_matching_profile_in_order_wins() {
    let strategy = strategy(vec![
        profile(
            "quic",
            Proto::Udp,
            &[443],
            Some("youtube.com\n"),
            None,
            kinds(&[ActionKind::Fake]),
        ),
        profile(
            "youtube",
            Proto::Tcp,
            &[443],
            Some("youtube.com\n"),
            None,
            kinds(&[ActionKind::Fake]),
        ),
        profile(
            "other",
            Proto::Tcp,
            &[443],
            Some("other.com\n"),
            None,
            kinds(&[ActionKind::Fake]),
        ),
        profile(
            "by address",
            Proto::Tcp,
            &[443],
            None,
            Some("142.250.0.0/15\n"),
            kinds(&[ActionKind::Fake]),
        ),
    ]);
    let (mut decider, mut flows) = harness(&strategy, None);

    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1000, 443, 1, &client_hello("www.youtube.com")),
        true,
        0,
    );
    assert_eq!(hit(&step), Some((1, TLS)));
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1001, 443, 1, &client_hello("other.com")),
        true,
        0,
    );
    assert_eq!(hit(&step), Some((2, TLS)));
    // Имени нет ни в одном хостлисте — работает профиль по адресу.
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1002, 443, 1, &client_hello("unknown.net")),
        true,
        0,
    );
    assert_eq!(hit(&step), Some((3, TLS)));
    // Адрес вне ипсета и имя вне хостлистов — профиля нет.
    let step = send(
        &mut decider,
        &mut flows,
        &tcp_to(ELSEWHERE, 1003, 443, 1, &client_hello("unknown.net")),
        true,
        0,
    );
    assert_eq!(hit(&step), None);
    // Другой порт: TCP-профили на 443 не подходят.
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1004, 8443, 1, &client_hello("www.youtube.com")),
        true,
        0,
    );
    assert_eq!(hit(&step), None);

    // QUIC на 443 — UDP-профиль.
    let datagram = quic_datagram(&client_hello("www.youtube.com")[5..], 0, 1200);
    let step = send(&mut decider, &mut flows, &datagram, true, 0);
    assert_eq!(hit(&step), Some((0, QUIC)));
}

#[test]
fn exclusion_lists_win_over_inclusion() {
    let mut p = profile(
        "tls",
        Proto::Tcp,
        &[443],
        Some("example.com\n"),
        None,
        kinds(&[ActionKind::Fake]),
    );
    p.hostlist_exclude = Some(Arc::new(HostList::from_text("bad.example.com\n")));
    p.ipset_exclude = Some(Arc::new(IpSet::from_text("1.2.3.0/24\n")));
    let strategy = strategy(vec![p]);
    let (mut decider, mut flows) = harness(&strategy, None);

    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1000, 443, 1, &client_hello("www.example.com")),
        true,
        0,
    );
    assert_eq!(hit(&step), Some((0, TLS)));
    // Хост в исключениях.
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1001, 443, 1, &client_hello("bad.example.com")),
        true,
        0,
    );
    assert_eq!(hit(&step), None);
    // Адрес в исключениях — даже с подходящим хостом.
    let step = send(
        &mut decider,
        &mut flows,
        &tcp_to([1, 2, 3, 4], 1002, 443, 1, &client_hello("www.example.com")),
        true,
        0,
    );
    assert_eq!(hit(&step), None);
}

#[test]
fn ipset_profile_with_only_exclude_hostlists_takes_any_host() {
    // Как профиль QUIC по ипсету в сборке: включающего хостлиста нет, есть только
    // исключения, — значит подходит любой хост, которого нет в исключениях.
    let mut p = profile(
        "quic-ipset",
        Proto::Udp,
        &[443],
        None,
        Some("162.159.128.0/19\n"),
        kinds(&[ActionKind::Fake]),
    );
    p.hostlist_exclude = Some(Arc::new(HostList::from_text("bad.example\n")));
    let strategy = strategy(vec![p]);
    let (mut decider, mut flows) = harness(&strategy, None);
    let hello = client_hello("example.com");
    let frames = testutil::crypto_frame(0, &hello[5..]);
    let payload = testutil::quic_initial(1, &[0x11; 8], 0, &frames, 1200);
    let listed = testutil::udp_ipv4(CLIENT, [162, 159, 135, 232], 5000, 443, &payload);
    let step = send(&mut decider, &mut flows, &listed, true, 0);
    assert_eq!(hit(&step), Some((0, QUIC)));
    // Адрес вне ипсета — профиль не подходит.
    let other = testutil::udp_ipv4(CLIENT, [142, 251, 1, 1], 5000, 443, &payload);
    let step = send(&mut decider, &mut flows, &other, true, 0);
    assert_eq!(hit(&step), None);
}

#[test]
fn a_hostlist_profile_waits_for_the_host() {
    let listed = strategy(vec![profile(
        "лист",
        Proto::Tcp,
        &[80, 443],
        Some("example.com\n"),
        None,
        kinds(&[ActionKind::Fake]),
    )]);
    let (mut decider, mut flows) = harness(&listed, None);

    // HTTP без заголовка Host.
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1000, 80, 1, b"GET / HTTP/1.1\r\nX: y\r\n\r\n"),
        true,
        0,
    );
    assert_eq!(hit(&step), None);
    // TLS без SNI.
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1001, 443, 1, &hello_without_sni()),
        true,
        0,
    );
    assert_eq!(hit(&step), None);

    // Профилю по портам имени не нужно: вид нагрузки и так известен — умолчанию
    // `payload = known` соответствуют и ClientHello без SNI, и запрос без Host.
    let ports = strategy(vec![profile(
        "порты",
        Proto::Tcp,
        &[80, 443],
        None,
        None,
        kinds(&[ActionKind::Fake]),
    )]);
    let (mut decider, mut flows) = harness(&ports, None);
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1000, 80, 1, b"GET / HTTP/1.1\r\nX: y\r\n\r\n"),
        true,
        0,
    );
    assert_eq!(hit(&step), Some((0, HTTP)));
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1001, 443, 1, &hello_without_sni()),
        true,
        0,
    );
    assert_eq!(hit(&step), Some((0, TLS)));
    // Нераспознанные данные — вид «неизвестно»: его `known` не берёт…
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1002, 443, 1, &[0x55; 40]),
        true,
        0,
    );
    assert_eq!(hit(&step), None);

    // …а `payload = all` берёт.
    let everything = strategy(vec![profile(
        "порты",
        Proto::Tcp,
        &[80, 443],
        None,
        None,
        vec![tuned(ActionKind::Fake, |action| {
            action.standard.payload = PayloadFilter::ALL;
        })],
    )]);
    let (mut decider, mut flows) = harness(&everything, None);
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1000, 443, 1, &[0x55; 40]),
        true,
        0,
    );
    assert_eq!(hit(&step), Some((0, Unknown)));
}

/// ClientHello с расширением server_name неизвестного вида: имени в нём нет.
fn hello_without_sni() -> Vec<u8> {
    let mut hello = client_hello("x");
    // Расширение server_name с именем «x»: тип 0, длина 6, список из 4 байт с одним именем.
    let extension = [0x00, 0x00, 0x00, 0x06, 0x00, 0x04, 0x00, 0x00, 0x01, b'x'];
    let at = hello
        .windows(extension.len())
        .position(|part| part == extension)
        .expect("extension");
    hello[at] = 0x12;
    hello[at + 1] = 0x34;
    assert_eq!(tls::client_hello_sni(&hello), None);
    hello
}

#[test]
fn each_action_takes_only_the_packets_allowed_to_it() {
    // Цепочка: фейк для ClientHello, фейк для запросов HTTP и разрез — ему по
    // умолчанию открыты все известные виды.
    let tcp_strategy = strategy(vec![profile(
        "порты",
        Proto::Tcp,
        &[80, 443],
        None,
        None,
        vec![
            tuned(ActionKind::Fake, |action| {
                action.standard.payload = PayloadFilter::parse("tls_client_hello").unwrap();
            }),
            tuned(ActionKind::Fake, |action| {
                action.standard.payload = PayloadFilter::parse("http_req").unwrap();
            }),
            Action::new(ActionKind::Multisplit),
        ],
    )]);
    let (mut decider, mut flows) = harness(&tcp_strategy, None);
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1000, 443, 1, &client_hello("a.example")),
        true,
        0,
    );
    assert_eq!(hit(&step), Some((0, TLS)));
    assert_eq!(active(&step), 0b101);
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1001, 80, 1, &testutil::http_request("a.example")),
        true,
        0,
    );
    assert_eq!(hit(&step), Some((0, HTTP)));
    assert_eq!(active(&step), 0b110);
    // Нераспознанные данные не подходят ни одному воздействию: цепочки нет.
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1002, 443, 1, &[0x55; 40]),
        true,
        0,
    );
    assert_eq!(hit(&step), None);

    // В профиле UDP разрезу места нет: он работает только с TCP.
    let strategy = strategy(vec![profile(
        "quic",
        Proto::Udp,
        &[443],
        None,
        None,
        vec![
            Action::new(ActionKind::Fake),
            Action::new(ActionKind::Multisplit),
        ],
    )]);
    let (mut decider, mut flows) = harness(&strategy, None);
    let step = send(
        &mut decider,
        &mut flows,
        &quic_datagram(&client_hello("a.example")[5..], 0, 1200),
        true,
        0,
    );
    assert_eq!(hit(&step), Some((0, QUIC)));
    assert_eq!(active(&step), 1);
}

#[test]
fn l7_filter_selects_discord_and_stun_datagrams() {
    let mut p = profile(
        "voice",
        Proto::Udp,
        &[],
        None,
        None,
        kinds(&[ActionKind::Fake]),
    );
    p.ports = vec![PortRange {
        first: 50000,
        last: 50100,
    }];
    p.l7 = vec![L7Filter::Discord, L7Filter::Stun];
    let strategy = strategy(vec![p]);
    let (mut decider, mut flows) = harness(&strategy, None);
    let discord = testutil::udp_ipv4(
        CLIENT,
        ELSEWHERE,
        40000,
        50001,
        &testutil::discord_address_request(),
    );
    let step = send(&mut decider, &mut flows, &discord, true, 0);
    assert_eq!(hit(&step), Some((0, Discord)));
    let stun = testutil::udp_ipv4(CLIENT, ELSEWHERE, 40000, 50002, &testutil::stun_request());
    let step = send(&mut decider, &mut flows, &stun, true, 0);
    assert_eq!(hit(&step), Some((0, STUN)));
    // Голосовой трафик без опознанного протокола и QUIC под фильтр не подходят.
    let voice = testutil::udp_ipv4(
        CLIENT,
        ELSEWHERE,
        40000,
        50003,
        &[0x80, 0x78, 0, 1, 0, 0, 0, 0, 0, 0],
    );
    let step = send(&mut decider, &mut flows, &voice, true, 0);
    assert_eq!(hit(&step), None);
    // QUIC Initial под фильтр «discord, stun» не подходит.
    let hello = client_hello("www.youtube.com");
    let frames = testutil::crypto_frame(0, &hello[5..]);
    let payload = testutil::quic_initial(1, &[0x11; 8], 0, &frames, 1200);
    let quic = testutil::udp_ipv4(CLIENT, ELSEWHERE, 40000, 50004, &payload);
    let step = send(&mut decider, &mut flows, &quic, true, 0);
    assert_eq!(hit(&step), None);
}

#[test]
fn wireguard_and_dht_need_a_profile_without_an_l7_filter() {
    // Вид нагрузки у них известный, но своего протокола для отбора `--filter-l7`
    // нет: их берёт только профиль без такого отбора — и с `payload = all`
    // рядом с ними встаёт и нераспознанный трафик.
    let mut any_payload = Action::new(ActionKind::Fake);
    any_payload.standard.payload = PayloadFilter::ALL;
    let any_strategy = strategy(vec![profile(
        "udp",
        Proto::Udp,
        &[],
        None,
        None,
        vec![any_payload],
    )]);
    let (mut decider, mut flows) = harness(&any_strategy, None);
    let mut wireguard = vec![0u8; 148];
    wireguard[0] = 1;
    let step = send(
        &mut decider,
        &mut flows,
        &testutil::udp_ipv4(CLIENT, ELSEWHERE, 40000, 51820, &wireguard),
        true,
        0,
    );
    assert_eq!(hit(&step), Some((0, WIREGUARD)));
    let step = send(
        &mut decider,
        &mut flows,
        &testutil::udp_ipv4(CLIENT, ELSEWHERE, 40000, 6881, b"d1xxxxxe"),
        true,
        0,
    );
    assert_eq!(hit(&step), Some((0, DHT)));
    let step = send(
        &mut decider,
        &mut flows,
        &testutil::udp_ipv4(CLIENT, ELSEWHERE, 40000, 6881, &[0x55; 40]),
        true,
        0,
    );
    assert_eq!(hit(&step), Some((0, Unknown)));
    // Пустая датаграмма — вид «пусто»: `all` берёт и его.
    let step = send(
        &mut decider,
        &mut flows,
        &testutil::udp_ipv4(CLIENT, ELSEWHERE, 40000, 6881, &[]),
        true,
        0,
    );
    assert_eq!(hit(&step), Some((0, PayloadKind::Empty)));

    // Умолчанию `known` соответствуют только известные виды.
    let known = strategy(vec![profile(
        "udp",
        Proto::Udp,
        &[],
        None,
        None,
        kinds(&[ActionKind::Fake]),
    )]);
    let (mut decider, mut flows) = harness(&known, None);
    for (datagram, kind) in [
        (wireguard, Some(WIREGUARD)),
        (b"d1xxxxxe".to_vec(), Some(DHT)),
        (vec![0x55; 40], None),
        (Vec::new(), None),
    ] {
        let step = send(
            &mut decider,
            &mut flows,
            &testutil::udp_ipv4(CLIENT, ELSEWHERE, 40000, 6881, &datagram),
            true,
            0,
        );
        assert_eq!(
            hit(&step),
            kind.map(|kind| (0, kind)),
            "датаграмма {datagram:?}"
        );
    }
}

/// Поток HTTP: SYN (если `syn_seen`) и `count` пакетов с данными, между ними —
/// пустые ACK. Возвращает маски воздействий для пакетов с данными: у первого
/// воздействия предел `limited`, у второго — нет.
fn http_masks(limited: Range, syn_seen: bool, count: usize) -> Vec<u64> {
    let mut first = Action::new(ActionKind::Fake);
    first.standard.out_range = limited;
    let strategy = strategy(vec![profile(
        "порты",
        Proto::Tcp,
        &[80],
        None,
        None,
        vec![first, Action::new(ActionKind::Fake)],
    )]);
    let (mut decider, mut flows) = harness(&strategy, None);
    let mut seq = 101;
    if syn_seen {
        let syn = testutil::tcp_ipv4_flags(CLIENT, GOOGLE, 1000, 80, 100, 0, TCP_SYN, &[]);
        assert_eq!(
            send(&mut decider, &mut flows, &syn, true, 0).action,
            Decision::Pass
        );
    }
    let mut masks = Vec::new();
    for index in 0..count {
        let now = 2 * index as u64;
        // Пустой ACK не считается пакетом направления и воздействия не получает.
        let ack = testutil::tcp_ipv4_flags(CLIENT, GOOGLE, 1000, 80, seq, 1, TCP_ACK, &[]);
        assert_eq!(
            send(&mut decider, &mut flows, &ack, true, now).action,
            Decision::Pass
        );
        let request = testutil::http_request("example.com");
        let step = send(
            &mut decider,
            &mut flows,
            &tcp(1000, 80, seq, &request),
            true,
            now + 1,
        );
        masks.push(active(&step));
        seq += request.len() as u32;
    }
    masks
}

#[test]
fn the_limit_belongs_to_the_action_and_is_inclusive() {
    // Предел у каждого воздействия свой, граница включительная: `-n3` — первые
    // три пакета направления, и SYN — первый из них. Второе воздействие —
    // второе в цепочке, его бит — второй.
    assert_eq!(http_masks(range("-n3"), true, 4), [3, 3, 2, 2]);
    // Без SYN счёт начинается с первого пакета с данными.
    assert_eq!(http_masks(range("-n3"), false, 4), [3, 3, 3, 2]);
    // `-d` считает только пакеты с данными — SYN не в счёте.
    assert_eq!(http_masks(range("-d2"), true, 3), [3, 3, 2]);
    assert_eq!(http_masks(range("-d2"), false, 3), [3, 3, 2]);
    // `-s` — смещение первого байта пакета от начала данных потока.
    assert_eq!(http_masks(range("-s1"), true, 2), [3, 2]);
    assert_eq!(http_masks(range("-s1"), false, 2), [3, 2]);
}

#[test]
fn later_segments_of_a_flow_carry_their_own_payload_kind() {
    // После ClientHello сегменты соединения TLS — вид «неизвестно»: умолчанию
    // `known` они не соответствуют и проходят как есть.
    let tls_strategy = strategy(vec![profile(
        "tls",
        Proto::Tcp,
        &[443],
        Some("youtube.com\n"),
        None,
        kinds(&[ActionKind::Fake]),
    )]);
    let (mut decider, mut flows) = harness(&tls_strategy, None);
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1000, 443, 1, &client_hello("www.youtube.com")),
        true,
        0,
    );
    assert_eq!(hit(&step), Some((0, TLS)));
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1000, 443, 462, &[0x17, 0x03, 0x03, 0x00, 0x10, 0xAA, 0xBB]),
        true,
        1,
    );
    assert_eq!(hit(&step), None);

    // С `payload = all` их берёт и воздействие без предела — но не то, что
    // отобрано по виду.
    let mut only_hello = Action::new(ActionKind::Fake);
    only_hello.standard.payload = PayloadFilter::parse("tls_client_hello").unwrap();
    let mut everything = Action::new(ActionKind::Fake);
    everything.standard.payload = PayloadFilter::ALL;
    let hello_strategy = strategy(vec![profile(
        "tls",
        Proto::Tcp,
        &[443],
        Some("youtube.com\n"),
        None,
        vec![only_hello, everything],
    )]);
    let (mut decider, mut flows) = harness(&hello_strategy, None);
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1000, 443, 1, &client_hello("www.youtube.com")),
        true,
        0,
    );
    assert_eq!(hit(&step), Some((0, TLS)));
    assert_eq!(active(&step), 3);
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1000, 443, 462, &[0x17, 0x03, 0x03, 0x00, 0x10, 0xAA, 0xBB]),
        true,
        1,
    );
    assert_eq!(hit(&step), Some((0, Unknown)));
    assert_eq!(active(&step), 2);

    // В HTTP каждый сегмент с данными — начало запроса.
    let strategy = strategy(vec![profile(
        "http",
        Proto::Tcp,
        &[80],
        Some("example.com\n"),
        None,
        kinds(&[ActionKind::Fake]),
    )]);
    let (mut decider, mut flows) = harness(&strategy, None);
    let request = testutil::http_request("example.com");
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(2000, 80, 1, &request),
        true,
        0,
    );
    assert_eq!(hit(&step), Some((0, HTTP)));
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(2000, 80, 1 + request.len() as u32, &request),
        true,
        1,
    );
    assert_eq!(hit(&step), Some((0, HTTP)));
}

#[test]
fn large_clienthello_is_assembled_from_two_segments() {
    let strategy = strategy(vec![profile(
        "youtube",
        Proto::Tcp,
        &[443],
        Some("youtube.com\n"),
        None,
        kinds(&[ActionKind::Fake]),
    )]);
    let (mut decider, mut flows) = harness(&strategy, None);
    let hello = testutil::client_hello_sni_last("www.youtube.com", 1800);
    assert_eq!(
        tls::client_hello_sni(&hello[..1200]),
        None,
        "в первом сегменте имени ещё нет"
    );

    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1000, 443, 100, &hello[..1200]),
        true,
        0,
    );
    assert_eq!(step.action, Decision::Hold);
    assert_eq!(step.release.len(), 0);
    assert_eq!(decider.holds(), 1);

    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1000, 443, 1300, &hello[1200..]),
        true,
        1,
    );
    assert_eq!(
        step.action,
        Decision::Hold,
        "текущий пакет ушёл в составе серии"
    );
    assert!(step.assembled);
    // Цепочка исполняется один раз по всему блоку с заголовками первого сегмента;
    // остальные сегменты уходят в решении и будут отброшены, если разрез удастся.
    assert_eq!(step.release.len(), 1);
    assert_eq!(step.release[0].0.bytes, tcp(1000, 443, 100, &hello[..1200]));
    assert_eq!(
        step.release[0].1,
        Decision::Assembled {
            profile: 0,
            kind: TLS,
            udp: false,
            mss: None,
            active: 1,
            window: WindowEdit::default(),
            request: hello.clone(),
            rest: vec![Held {
                bytes: tcp(1000, 443, 1300, &hello[1200..]),
                addr: ADDR,
            }],
        }
    );
    assert_eq!(decider.holds(), 0);
    assert!(decider.expire(&mut flows, 10_000).is_empty());
    // Дальнейшие данные потока не трогаются.
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1000, 443, 1900, &[0x17, 0x03, 0x03, 0x00, 0x01, 0xAA]),
        true,
        2,
    );
    assert_eq!(hit(&step), None);

    // Имени нет в листе: обе части уходят как есть.
    let hello = testutil::client_hello_sni_last("www.other.net", 1800);
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1001, 443, 100, &hello[..1200]),
        true,
        10,
    );
    assert_eq!(step.action, Decision::Hold);
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1001, 443, 1300, &hello[1200..]),
        true,
        11,
    );
    assert!(step.assembled);
    assert_eq!(step.release.len(), 2);
    assert_eq!(step.release[0].1, Decision::Pass);
    assert_eq!(step.release[1].1, Decision::Pass);
    assert_eq!(
        step.release[1].0.bytes,
        tcp(1001, 443, 1300, &hello[1200..])
    );
}

#[test]
fn delayed_parts_are_released_when_the_rest_does_not_come() {
    let strategy = strategy(vec![profile(
        "youtube",
        Proto::Tcp,
        &[443],
        Some("youtube.com\n"),
        None,
        kinds(&[ActionKind::Fake]),
    )]);
    let (mut decider, mut flows) = harness(&strategy, None);
    let hello = testutil::client_hello_sni_last("www.youtube.com", 1800);
    send(
        &mut decider,
        &mut flows,
        &tcp(1000, 443, 100, &hello[..1200]),
        true,
        0,
    );
    assert!(decider.expire(&mut flows, HOLD_MS - 1).is_empty());
    let expired = decider.expire(&mut flows, HOLD_MS);
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].0.bytes, tcp(1000, 443, 100, &hello[..1200]));
    assert_eq!(expired[0].1, Decision::Pass);
    assert_eq!(decider.holds(), 0);
    // Опоздавший хвост уже ничего не соберёт: поток не трогается.
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1000, 443, 1300, &hello[1200..]),
        true,
        HOLD_MS + 1,
    );
    assert_eq!(hit(&step), None);
}

#[test]
fn unexpected_segment_releases_the_delayed_one() {
    let strategy = strategy(vec![profile(
        "youtube",
        Proto::Tcp,
        &[443],
        Some("youtube.com\n"),
        None,
        kinds(&[ActionKind::Fake]),
    )]);
    let (mut decider, mut flows) = harness(&strategy, None);
    let hello = testutil::client_hello_sni_last("www.youtube.com", 1800);
    send(
        &mut decider,
        &mut flows,
        &tcp(1000, 443, 100, &hello[..1200]),
        true,
        0,
    );
    // Повтор первого сегмента вместо продолжения.
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1000, 443, 100, &hello[..1200]),
        true,
        1,
    );
    assert_eq!(step.action, Decision::Pass);
    assert_eq!(step.release.len(), 1);
    assert_eq!(step.release[0].1, Decision::Pass);
    assert_eq!(decider.holds(), 0);
}

#[test]
fn quic_clienthello_across_two_packets_is_assembled() {
    let listed = strategy(vec![profile(
        "quic",
        Proto::Udp,
        &[443],
        Some("youtube.com\n"),
        None,
        kinds(&[ActionKind::Fake]),
    )]);
    let (mut decider, mut flows) = harness(&listed, None);
    let hello = testutil::client_hello_sni_last("www.youtube.com", 1800);
    let handshake = &hello[5..];
    let first = testutil::crypto_frame(0, &handshake[..1000]);
    let second = testutil::crypto_frame(1000, &handshake[1000..]);
    let packet = |frames: &[u8], pn: u64, port: u16| {
        testutil::udp_ipv4(
            CLIENT,
            GOOGLE,
            port,
            443,
            &testutil::quic_initial(1, &[0x11; 8], pn, frames, 1200),
        )
    };

    let step = send(&mut decider, &mut flows, &packet(&first, 0, 5000), true, 0);
    assert_eq!(step.action, Decision::Hold);
    let step = send(&mut decider, &mut flows, &packet(&second, 1, 5000), true, 1);
    assert!(step.assembled);
    assert_eq!(step.release.len(), 1);
    assert_eq!(step.release[0].0.bytes, packet(&first, 0, 5000));
    assert_eq!(
        step.release[0].1,
        Decision::Assembled {
            profile: 0,
            kind: QUIC,
            udp: true,
            mss: None,
            active: 1,
            window: WindowEdit::default(),
            request: handshake.to_vec(),
            rest: vec![Held {
                bytes: packet(&second, 1, 5000),
                addr: ADDR,
            }],
        }
    );
    assert_eq!(decider.holds(), 0);

    // Целиком в одном пакете — без задержки.
    let small = client_hello("www.youtube.com");
    let whole = testutil::crypto_frame(0, &small[5..]);
    let step = send(&mut decider, &mut flows, &packet(&whole, 0, 5001), true, 2);
    assert_eq!(hit(&step), Some((0, QUIC)));

    // Initial без ClientHello (не читается) проходит мимо профиля с хостлистом…
    let garbage = testutil::crypto_frame(0, &[0x02, 0, 0, 3, 1, 2, 3]);
    let step = send(
        &mut decider,
        &mut flows,
        &packet(&garbage, 0, 5002),
        true,
        3,
    );
    assert_eq!(hit(&step), None);

    // …а в профиле по адресу получает воздействие — как вид `quic_initial`.
    let by_address = strategy(vec![profile(
        "по адресу",
        Proto::Udp,
        &[443],
        None,
        Some("142.251.0.0/16\n"),
        kinds(&[ActionKind::Fake]),
    )]);
    let (mut decider, mut flows) = harness(&by_address, None);
    let step = send(
        &mut decider,
        &mut flows,
        &packet(&garbage, 0, 5003),
        true,
        0,
    );
    assert_eq!(hit(&step), Some((0, QUIC)));
}

#[test]
fn mss_of_the_flow_comes_from_its_syn() {
    // SYN с опцией MSS 536 (MTU 576): предел доходит до решения.
    let strategy = strategy(vec![profile(
        "p",
        Proto::Tcp,
        &[443],
        None,
        None,
        kinds(&[ActionKind::Fake]),
    )]);
    let (mut decider, mut flows) = harness(&strategy, None);
    let mut syn = testutil::tcp_ipv4_flags(CLIENT, GOOGLE, 1000, 443, 7, 0, TCP_SYN, &[]);
    syn.splice(40..40, [2, 4, 0x02, 0x18]);
    let total = u16::from_be_bytes([syn[2], syn[3]]) + 4;
    syn[2..4].copy_from_slice(&total.to_be_bytes());
    syn[32] = 0x60;
    testutil::fix_checksums(&mut syn);
    assert_eq!(
        send(&mut decider, &mut flows, &syn, true, 0).action,
        Decision::Pass
    );
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1000, 443, 8, &client_hello("a.example")),
        true,
        1,
    );
    assert!(matches!(
        step.action,
        Decision::Chain { mss: Some(536), .. }
    ));
    // Поток без SYN предела не знает.
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1001, 443, 8, &client_hello("a.example")),
        true,
        2,
    );
    assert!(matches!(step.action, Decision::Chain { mss: None, .. }));
}

#[test]
fn autolist_profile_passes_unlisted_hosts_until_they_fail_three_times() {
    let mut p = profile(
        "trap",
        Proto::Tcp,
        &[443],
        Some("listed.com\n"),
        None,
        kinds(&[ActionKind::Fake]),
    );
    p.autolist = true;
    let strategy = strategy(vec![p]);
    let autolist = AutoList::empty();
    let (mut decider, mut flows) = harness(&strategy, Some(&autolist));

    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1000, 443, 1, &client_hello("www.listed.com")),
        true,
        0,
    );
    assert_eq!(hit(&step), Some((0, TLS)));
    // Хоста нет в листе: проходит, но поток под наблюдением.
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1001, 443, 1, &client_hello("new.example")),
        true,
        0,
    );
    assert_eq!(hit(&step), None);
    assert!(
        flows
            .get(&FlowKey::new(
                &Packet::parse(&tcp(1001, 443, 1, &[])).unwrap(),
                true
            ))
            .unwrap()
            .watch
    );
    assert!(
        !flows
            .get(&FlowKey::new(
                &Packet::parse(&tcp(1000, 443, 1, &[])).unwrap(),
                true
            ))
            .unwrap()
            .watch
    );

    // Две неудачи — рано, но каждая отмечена в шаге.
    send(
        &mut decider,
        &mut flows,
        &tcp(1002, 443, 1, &client_hello("new.example")),
        true,
        1000,
    );
    for (port, now) in [(1001u16, 0u64), (1002, 1000)] {
        let rst = testutil::tcp_ipv4_flags(GOOGLE, CLIENT, 443, port, 1, 1, TCP_RST, &[]);
        let step = send(&mut decider, &mut flows, &rst, false, now);
        assert!(step.failed);
        assert!(step.event.is_none());
    }
    assert!(!autolist.contains(b"new.example"));
    // Третья — хост в автолисте.
    let rst = testutil::tcp_ipv4_flags(GOOGLE, CLIENT, 443, 1003, 1, 1, TCP_RST, &[]);
    // Порт 1003 ещё не видел запроса: сначала он должен его отправить.
    send(
        &mut decider,
        &mut flows,
        &tcp(1003, 443, 1, &client_hello("new.example")),
        true,
        2000,
    );
    let step = send(&mut decider, &mut flows, &rst, false, 2000);
    assert!(step.failed);
    assert_eq!(
        step.event,
        Some(Event::AutolistAdded("new.example".to_owned()))
    );
    assert!(autolist.contains(b"new.example"));
    // Второй RST того же потока уже не неудача.
    let step = send(&mut decider, &mut flows, &rst, false, 2001);
    assert!(!step.failed);
    // Следующее соединение уже с воздействием.
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1004, 443, 1, &client_hello("new.example")),
        true,
        3000,
    );
    assert_eq!(hit(&step), Some((0, TLS)));
}

#[test]
fn autolist_profile_leaves_unlisted_hosts_to_profiles_by_address() {
    // Как у оригинала: хосту вне листов достаётся профиль по адресу, а не
    // пропуск. Профиль с автолистом не должен его заслонять.
    let mut domains = profile(
        "Domain TLS",
        Proto::Tcp,
        &[443],
        Some("youtube.com\n"),
        None,
        kinds(&[ActionKind::Fake]),
    );
    domains.autolist = true;
    let mut addresses = profile(
        "IP TLS",
        Proto::Tcp,
        &[443],
        None,
        Some("0.0.0.0/0"),
        kinds(&[ActionKind::Multisplit]),
    );
    // У профиля по адресу — лист исключений, как у шаблона `h` сборки.
    addresses.hostlist_exclude = Some(Arc::new(HostList::from_text("blocked.example\n")));
    let strategy = strategy(vec![domains, addresses]);
    let autolist = AutoList::empty();
    let (mut decider, mut flows) = harness(&strategy, Some(&autolist));
    let watched = |flows: &FlowTable, port: u16| {
        flows
            .get(&FlowKey::new(
                &Packet::parse(&tcp(port, 443, 1, &[])).unwrap(),
                true,
            ))
            .unwrap()
            .watch
    };

    // Хост в листе — профиль с автолистом, поток не наблюдается.
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1000, 443, 1, &client_hello("www.youtube.com")),
        true,
        0,
    );
    assert_eq!(hit(&step), Some((0, TLS)));
    assert!(!watched(&flows, 1000));
    // Хост вне листов — профиль по адресу; детектор поток наблюдает.
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1001, 443, 1, &client_hello("example.com")),
        true,
        0,
    );
    assert_eq!(hit(&step), Some((1, TLS)));
    assert!(watched(&flows, 1001));
    // Имя из автолиста — снова профиль с автолистом.
    autolist.add(b"found.example").unwrap();
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1002, 443, 1, &client_hello("found.example")),
        true,
        0,
    );
    assert_eq!(hit(&step), Some((0, TLS)));
    assert!(!watched(&flows, 1002));
    // Имя в исключениях у обоих профилей — пакет проходит, поток наблюдается.
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(1003, 443, 1, &client_hello("blocked.example")),
        true,
        0,
    );
    assert_eq!(hit(&step), None);
    assert!(watched(&flows, 1003));
}

#[test]
fn success_or_a_long_pause_resets_the_failure_series() {
    let mut p = profile(
        "trap",
        Proto::Tcp,
        &[443],
        None,
        None,
        kinds(&[ActionKind::Fake]),
    );
    p.autolist = true;
    let strategy = strategy(vec![p]);
    let autolist = AutoList::empty();
    let (mut decider, mut flows) = harness(&strategy, Some(&autolist));
    let mut port = 1000u16;
    let mut now = 0u64;

    // Неудача, успех, затем две неудачи — серии из трёх нет.
    /// Неудачный поток: запрос и RST в ответ.
    fn fail(
        decider: &mut Decider<'_>,
        flows: &mut FlowTable,
        host: &str,
        port: &mut u16,
        now: &mut u64,
    ) -> Step {
        *port += 1;
        *now += 1000;
        send(
            decider,
            flows,
            &tcp(*port, 443, 1, &client_hello(host)),
            true,
            *now,
        );
        let rst = testutil::tcp_ipv4_flags(GOOGLE, CLIENT, 443, *port, 1, 1, TCP_RST, &[]);
        send(decider, flows, &rst, false, *now)
    }
    let first = fail(&mut decider, &mut flows, "c.example", &mut port, &mut now);
    assert!(first.failed);
    assert!(first.event.is_none());
    // Успех: клиент шлёт данные за пределами первого запроса.
    port += 1;
    now += 1000;
    send(
        &mut decider,
        &mut flows,
        &tcp(port, 443, 1, &client_hello("c.example")),
        true,
        now,
    );
    send(
        &mut decider,
        &mut flows,
        &tcp(port, 443, 600, &[0x17, 0x03, 0x03, 0x00, 0x01, 0xAA]),
        true,
        now,
    );
    let second = fail(&mut decider, &mut flows, "c.example", &mut port, &mut now);
    assert!(second.event.is_none(), "после успеха серия началась заново");
    let third = fail(&mut decider, &mut flows, "c.example", &mut port, &mut now);
    assert!(third.event.is_none());
    let fourth = fail(&mut decider, &mut flows, "c.example", &mut port, &mut now);
    assert_eq!(
        fourth.event,
        Some(Event::AutolistAdded("c.example".to_owned()))
    );
    // Пауза дольше окна тоже сбрасывает серию.
    port += 1;
    now += 70_000;
    send(
        &mut decider,
        &mut flows,
        &tcp(port, 443, 1, &client_hello("d.example")),
        true,
        now,
    );
    let rst = testutil::tcp_ipv4_flags(GOOGLE, CLIENT, 443, port, 1, 1, TCP_RST, &[]);
    let step = send(&mut decider, &mut flows, &rst, false, now);
    assert!(step.event.is_none());
    port += 1;
    now += 1000;
    send(
        &mut decider,
        &mut flows,
        &tcp(port, 443, 1, &client_hello("d.example")),
        true,
        now,
    );
    let rst = testutil::tcp_ipv4_flags(GOOGLE, CLIENT, 443, port, 1, 1, TCP_RST, &[]);
    let step = send(&mut decider, &mut flows, &rst, false, now);
    assert!(step.event.is_none());
}

#[test]
fn retransmissions_redirects_and_silent_udp_count_as_failures() {
    let mut p = profile(
        "trap",
        Proto::Tcp,
        &[80, 443],
        None,
        None,
        kinds(&[ActionKind::Fake]),
    );
    p.autolist = true;
    let mut q = profile(
        "trap udp",
        Proto::Udp,
        &[443],
        None,
        None,
        kinds(&[ActionKind::Fake]),
    );
    q.autolist = true;
    let strategy = strategy(vec![p, q]);
    let autolist = AutoList::empty();
    let (mut decider, mut flows) = harness(&strategy, Some(&autolist));
    let verdict = |flows: &FlowTable, bytes: &[u8]| {
        flows
            .get(&FlowKey::new(&Packet::parse(bytes).unwrap(), true))
            .map(|flow| flow.verdict)
    };

    // Три повтора запроса — неудача; четвёртый счётчика не удваивает.
    for _ in 0..4 {
        send(
            &mut decider,
            &mut flows,
            &tcp(2000, 443, 1, &client_hello("x.example")),
            true,
            0,
        );
    }
    assert_eq!(
        verdict(&flows, &tcp(2000, 443, 1, &[])),
        Some(Verdict::Failed)
    );
    // Ответ HTTP с редиректом на чужой домен.
    let request = testutil::http_request("y.example");
    send(
        &mut decider,
        &mut flows,
        &tcp(2001, 80, 1, &request),
        true,
        0,
    );
    assert_eq!(verdict(&flows, &tcp(2001, 80, 1, &[])), Some(Verdict::Open));
    let reply = b"HTTP/1.1 302 Found\r\nLocation: http://warning.example.net/\r\n\r\n";
    let reply = testutil::tcp_ipv4_flags(
        GOOGLE,
        CLIENT,
        80,
        2001,
        1,
        1 + request.len() as u32,
        TCP_ACK,
        reply,
    );
    send(&mut decider, &mut flows, &reply, false, 5);
    assert_eq!(
        verdict(&flows, &tcp(2001, 80, 1, &[])),
        Some(Verdict::Failed)
    );
    // Редирект на свой домен — не неудача.
    let request = testutil::http_request("z.example");
    send(
        &mut decider,
        &mut flows,
        &tcp(2002, 80, 1, &request),
        true,
        0,
    );
    let reply = b"HTTP/1.1 302 Found\r\nLocation: https://www.z.example/login\r\n\r\n";
    let reply = testutil::tcp_ipv4_flags(
        GOOGLE,
        CLIENT,
        80,
        2002,
        1,
        1 + request.len() as u32,
        TCP_ACK,
        reply,
    );
    send(&mut decider, &mut flows, &reply, false, 5);
    assert_eq!(verdict(&flows, &tcp(2002, 80, 1, &[])), Some(Verdict::Open));

    // UDP: три Initial без ответа — неудача; другой пакет — успех.
    let handshake = &client_hello("q.example")[5..];
    let frames = testutil::crypto_frame(0, handshake);
    for pn in 0..4u64 {
        let datagram = testutil::udp_ipv4(
            CLIENT,
            GOOGLE,
            6000,
            443,
            &testutil::quic_initial(1, &[0x11; 8], pn, &frames, 1200),
        );
        send(&mut decider, &mut flows, &datagram, true, 0);
    }
    assert_eq!(
        verdict(&flows, &testutil::udp_ipv4(CLIENT, GOOGLE, 6000, 443, &[])),
        Some(Verdict::Failed)
    );
    let other = testutil::udp_ipv4(
        CLIENT,
        GOOGLE,
        6001,
        443,
        &[0x40, 0, 0, 1, 0, 0, 0, 0, 0, 0],
    );
    let first = testutil::udp_ipv4(
        CLIENT,
        GOOGLE,
        6001,
        443,
        &testutil::quic_initial(1, &[0x11; 8], 0, &frames, 1200),
    );
    send(&mut decider, &mut flows, &first, true, 0);
    send(&mut decider, &mut flows, &other, true, 1);
    assert_eq!(
        verdict(&flows, &testutil::udp_ipv4(CLIENT, GOOGLE, 6001, 443, &[])),
        Some(Verdict::Success)
    );
}

const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_ACK: u8 = 0x10;

#[test]
fn syndata_replaces_the_client_syn() {
    // Раньше профиля с syndata стоит профиль с автолистом: SYN без имени хоста
    // ему не на что применить, и он не должен заслонять SYN.
    let mut domains = profile(
        "domains",
        Proto::Tcp,
        &[80, 443],
        Some("youtube.com\n"),
        None,
        kinds(&[ActionKind::Fake]),
    );
    domains.autolist = true;
    // Предел `-n1`: SYN — первый пакет направления, граница включительная.
    let with_syndata = profile(
        "syndata",
        Proto::Tcp,
        &[443],
        None,
        Some("142.251.0.0/16\n"),
        vec![
            Action::new(ActionKind::Fake),
            tuned(ActionKind::Syndata, |action| {
                action.standard.out_range = range("-n1");
            }),
        ],
    );
    let main = strategy(vec![domains, with_syndata]);
    let (mut decider, mut flows) = harness(&main, None);
    let syn = |client_port: u16, server: [u8; 4], seq: u32| {
        testutil::tcp_ipv4_flags(CLIENT, server, client_port, 443, seq, 0, 0x02, &[])
    };
    let step = send(
        &mut decider,
        &mut flows,
        &syn(51_000, GOOGLE, 7),
        true,
        1_000,
    );
    // SYN получает цепочку профиля по адресу: активно только `syndata`.
    assert_eq!(
        step.action,
        Decision::Chain {
            profile: 1,
            kind: Empty,
            udp: false,
            mss: None,
            active: 0b10,
            window: WindowEdit::default(),
        }
    );
    // Адрес вне ипсета — SYN как есть.
    let step = send(
        &mut decider,
        &mut flows,
        &syn(51_000, ELSEWHERE, 7),
        true,
        1_000,
    );
    assert_eq!(step.action, Decision::Pass);
    // SYN с данными не трогается: их изменение ломает соединение.
    let with_data = testutil::tcp_ipv4_flags(CLIENT, GOOGLE, 51_001, 443, 7, 0, 0x02, &[1, 2, 3]);
    let step = send(&mut decider, &mut flows, &with_data, true, 1_000);
    assert_eq!(step.action, Decision::Pass);
    // SYN с опцией TCP Fast Open — тоже: данные в нём настоящие.
    let mut tfo = syn(51_002, GOOGLE, 7);
    tfo.splice(40..40, [2, 4, 0x05, 0xB4, 34, 4, 0, 0, 1, 1]);
    let total = u16::from_be_bytes([tfo[2], tfo[3]]) + 8;
    tfo[2..4].copy_from_slice(&total.to_be_bytes());
    tfo[32] = 0x70;
    testutil::fix_checksums(&mut tfo);
    let step = send(&mut decider, &mut flows, &tfo, true, 1_000);
    assert_eq!(step.action, Decision::Pass);
    // Предел `x` закрывает воздействие и для SYN.
    let closed = strategy(vec![profile(
        "syndata",
        Proto::Tcp,
        &[443],
        None,
        None,
        vec![tuned(ActionKind::Syndata, |action| {
            action.standard.out_range = Range::Never;
        })],
    )]);
    let (mut closed, mut flows) = harness(&closed, None);
    let step = send(
        &mut closed,
        &mut flows,
        &syn(51_003, GOOGLE, 7),
        true,
        1_000,
    );
    assert_eq!(step.action, Decision::Pass);
    // Данные после SYN обрабатываются как обычно: ClientHello называет хост из
    // хостлиста, и профиль подбирается заново — уже по имени.
    let hello = tcp(51_000, 443, 8, &client_hello("www.youtube.com"));
    let step = send(&mut decider, &mut flows, &hello, true, 1_010);
    assert_eq!(hit(&step), Some((0, TLS)));
}

#[test]
fn l3_filter_keeps_the_other_ip_version_out() {
    let plain = strategy(vec![profile(
        "v4 only",
        Proto::Tcp,
        &[443],
        None,
        None,
        vec![tuned(ActionKind::Fake, |action| {
            action.standard.payload = PayloadFilter::ALL;
        })],
    )]);
    let v4 = Strategy {
        profiles: vec![Profile {
            l3: Some(crate::strategy::L3::Ipv4),
            ..plain.profiles.into_iter().next().unwrap()
        }],
        ..plain
    };
    let (mut decider, mut flows) = harness(&v4, None);
    let payload = [0x16u8, 0x03, 0x01, 0x00, 0x10];
    // IPv4 подходит — неизвестный протокол с `payload = all` получает воздействие.
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(51_000, 443, 7, &payload),
        true,
        1_000,
    );
    assert_eq!(hit(&step), Some((0, Unknown)));
    // IPv6 — нет.
    let v6 = testutil::tcp_ipv6(&payload);
    let step = send(&mut decider, &mut flows, &v6, true, 1_000);
    assert_eq!(hit(&step), None);
    // SYN с данными тоже подчиняется версии: IPv6 SYN профиль ipv4 не берёт.
    let syn_strategy = strategy(vec![profile(
        "v4 syn",
        Proto::Tcp,
        &[443],
        None,
        None,
        kinds(&[ActionKind::Syndata]),
    )]);
    let strategy = Strategy {
        profiles: vec![Profile {
            l3: Some(crate::strategy::L3::Ipv4),
            ..syn_strategy.profiles.into_iter().next().unwrap()
        }],
        ..syn_strategy
    };
    let (mut decider, mut flows) = harness(&strategy, None);
    let syn = testutil::tcp_ipv4_flags(CLIENT, GOOGLE, 51_000, 443, 7, 0, 0x02, &[]);
    assert_eq!(
        send(&mut decider, &mut flows, &syn, true, 1_000).action,
        Decision::Chain {
            profile: 0,
            kind: Empty,
            udp: false,
            mss: None,
            active: 1,
            window: WindowEdit::default(),
        }
    );
    assert_eq!(
        send(&mut decider, &mut flows, &tcp_v6_syn(), true, 1_000).action,
        Decision::Pass
    );
}

/// SYN без опций по IPv6.
fn tcp_v6_syn() -> Vec<u8> {
    let mut pkt = testutil::tcp_ipv6(&[]);
    // Флаги лежат в 13-м байте TCP-заголовка; заголовок IPv6 с Hop-by-Hop — 48 байтов.
    pkt[48 + 13] = 0x02;
    testutil::fix_checksums(&mut pkt);
    pkt
}

// --- Правки окна (`Youtube WS`) ----------------------------------------------

const TCP_FIN: u8 = 0x01;
const TCP_PSH: u8 = 0x08;
const WS_HOST: &str = "rr4---sn-jvhnu5g-c35d.googlevideo.com";

/// Профиль `GooglevideoWS` из general: подставной сброс, умножение окна, правка
/// окна и замыкающий разрез.
fn ws_profile(last: Action) -> Profile {
    profile(
        "GooglevideoWS",
        Proto::Tcp,
        &[443],
        Some("googlevideo.com\n"),
        None,
        vec![
            Action::new(ActionKind::WssizeFirstRetry),
            tuned(ActionKind::WssizeCompensate, |action| {
                action.standard.in_range = range("-s1");
            }),
            tuned(ActionKind::Wssize, |action| {
                action.args.wsize = Some(1);
                action.args.scale = Some(1);
            }),
            last,
        ],
    )
}

/// SYN клиента: окно 65535, MSS 1460, множитель 8 — как в захвате оригинала.
fn syn(sport: u16, seq: u32) -> Vec<u8> {
    syn_scaled(sport, seq, 8)
}

fn syn_scaled(sport: u16, seq: u32, scale: u8) -> Vec<u8> {
    testutil::tcp_ipv4_options(
        CLIENT,
        GOOGLE,
        sport,
        443,
        seq,
        0,
        TCP_SYN,
        65535,
        &testutil::syn_options(1460, scale, 7_200_887, 0),
        &[],
    )
}

/// SYN-ACK сервера: окно 65535, MSS 1412, множитель 8.
fn synack(dport: u16, seq: u32, ack: u32) -> Vec<u8> {
    synack_scaled(dport, seq, ack, Some(8))
}

fn synack_scaled(dport: u16, seq: u32, ack: u32, scale: Option<u8>) -> Vec<u8> {
    testutil::tcp_ipv4_options(
        GOOGLE,
        CLIENT,
        443,
        dport,
        seq,
        ack,
        TCP_SYN | TCP_ACK,
        65535,
        &testutil::synack_options(1412, 1_680_959_323, 7_200_887, scale),
        &[],
    )
}

fn bare_ack(sport: u16, seq: u32, ack: u32) -> Vec<u8> {
    data_packet(sport, seq, ack, TCP_ACK, 255, &[])
}

fn hello(sport: u16, seq: u32, ack: u32, sni: &str) -> Vec<u8> {
    data_packet(sport, seq, ack, TCP_ACK | TCP_PSH, 255, &client_hello(sni))
}

fn data_packet(sport: u16, seq: u32, ack: u32, flags: u8, window: u16, payload: &[u8]) -> Vec<u8> {
    testutil::tcp_ipv4_options(
        CLIENT,
        GOOGLE,
        sport,
        443,
        seq,
        ack,
        flags,
        window,
        &testutil::data_options(7_200_904, 1_680_959_323),
        payload,
    )
}

/// Профиль, вид нагрузки, маска воздействий, MSS и правка окна — если пакету
/// назначена цепочка.
type Assigned = (usize, PayloadKind, u64, Option<u16>, WindowEdit);

fn chain_of(step: &Step) -> Option<Assigned> {
    match step.action {
        Decision::Chain {
            profile,
            kind,
            mss,
            active,
            window,
            ..
        } => Some((profile, kind, active, mss, window)),
        _ => None,
    }
}

/// Правка окна из решения — если пакету назначена цепочка.
fn window_of(step: &Step) -> Option<WindowEdit> {
    chain_of(step).map(|(_, _, _, _, window)| window)
}

fn edit(window: Option<u16>, scale: Option<u8>, reset: bool) -> WindowEdit {
    WindowEdit {
        window,
        scale,
        reset,
    }
}

/// Окно 1 без множителя и сброса — правка `wssize` после рукопожатия.
const SMALL: WindowEdit = WindowEdit {
    window: Some(1),
    scale: None,
    reset: false,
};

#[test]
fn first_connection_is_reset_and_the_next_one_gets_a_small_window() {
    // Как в захвате оригинала (ws-disorder): первое соединение к адресу сброшено,
    // повторное идёт с окном и множителем клиента, переписанными до 1.
    let strategy = strategy(vec![ws_profile(Action::new(ActionKind::Multidisorder))]);
    let (mut decider, mut flows) = harness(&strategy, None);

    // Первое соединение: имя хоста неизвестно — SYN без профиля, окно и множитель целы.
    assert_eq!(
        send(&mut decider, &mut flows, &syn(49_832, 1000), true, 0).action,
        Decision::Pass
    );
    assert_eq!(
        send(
            &mut decider,
            &mut flows,
            &synack(49_832, 5000, 1001),
            false,
            5
        )
        .action,
        Decision::Pass
    );
    assert_eq!(
        send(
            &mut decider,
            &mut flows,
            &bare_ack(49_832, 1001, 5001),
            true,
            10
        )
        .action,
        Decision::Pass
    );
    // ClientHello называет googlevideo: подставной сброс; меньше MSS сервера.
    let step = send(
        &mut decider,
        &mut flows,
        &hello(49_832, 1001, 5001, WS_HOST),
        true,
        20,
    );
    assert_eq!(
        chain_of(&step),
        Some((0, TLS, 0b1111, Some(1412), edit(Some(1), None, true)))
    );

    // Повторное соединение: SYN уже с именем из кэша — окно 1 и множитель 1.
    assert_eq!(
        chain_of(&send(
            &mut decider,
            &mut flows,
            &syn(49_834, 2000),
            true,
            1000
        )),
        Some((0, Empty, 0b0110, Some(1460), edit(Some(1), Some(1), false)))
    );
    assert_eq!(
        send(
            &mut decider,
            &mut flows,
            &synack(49_834, 6000, 2001),
            false,
            1005
        )
        .action,
        Decision::Pass
    );
    // Пустой ACK до данных — окно 1.
    assert_eq!(
        chain_of(&send(
            &mut decider,
            &mut flows,
            &bare_ack(49_834, 2001, 6001),
            true,
            1010
        )),
        Some((0, Empty, 0b0110, Some(1412), SMALL))
    );
    // ClientHello: окно 1; правка окна после первого пакета с данными отсекается.
    let len = client_hello(WS_HOST).len() as u32;
    assert_eq!(
        chain_of(&send(
            &mut decider,
            &mut flows,
            &hello(49_834, 2001, 6001, WS_HOST),
            true,
            1020
        )),
        Some((0, TLS, 0b1110, Some(1412), SMALL))
    );
    // Чистый ACK после первых данных: окно умножается на 2^(8-1) = 128.
    assert_eq!(
        chain_of(&send(
            &mut decider,
            &mut flows,
            &bare_ack(49_834, 2001 + len, 6003),
            true,
            1300
        )),
        Some((
            0,
            Empty,
            0b0010,
            Some(1412),
            edit(Some(32_640), None, false)
        ))
    );
    // Окно умножается и у пакетов с данными, и у FIN: у умножения проверяются
    // только ACK, SYN и RST.
    for (flags, window, scaled) in [
        (TCP_ACK | TCP_PSH, 255, 32_640),
        (TCP_ACK | TCP_FIN, 255, 32_640),
        (TCP_ACK, 252, 32_256),
    ] {
        let bytes = data_packet(49_834, 2500, 7000, flags, window, &[0x17; 24]);
        let step = send(&mut decider, &mut flows, &bytes, true, 1400);
        assert_eq!(
            window_of(&step),
            Some(edit(Some(scaled), None, false)),
            "флаги {flags:#04x}"
        );
    }
}

#[test]
fn repeated_hello_is_dropped_for_two_seconds_then_gives_up() {
    let strategy = strategy(vec![ws_profile(Action::new(ActionKind::Multidisorder))]);
    let (mut decider, mut flows) = harness(&strategy, None);
    send(&mut decider, &mut flows, &syn(40_000, 1000), true, 0);
    send(
        &mut decider,
        &mut flows,
        &synack(40_000, 5000, 1001),
        false,
        5,
    );
    let hello = hello(40_000, 1001, 5001, WS_HOST);
    assert!(
        window_of(&send(&mut decider, &mut flows, &hello, true, 20))
            .is_some_and(|window| window.reset)
    );
    // Повтор в течение двух секунд отбрасывается без новых сбросов.
    let step = send(&mut decider, &mut flows, &hello, true, 1020);
    assert!(window_of(&step).is_some_and(|window| window.reset));
    assert_eq!(decider.resets[0].count, 1, "новых сбросов не было");
    // Позже воздействие отсекается: ClientHello идёт по остальной цепочке. Окно
    // не умножается: у первого соединения умножение не видело ни SYN, ни SYN-ACK.
    let step = send(&mut decider, &mut flows, &hello, true, 2020);
    assert_eq!(
        chain_of(&step),
        Some((0, TLS, 0b1010, Some(1412), WindowEdit::default()))
    );
}

#[test]
fn reset_budget_is_eight_per_address_and_port_in_ten_seconds() {
    let strategy = strategy(vec![ws_profile(Action::new(ActionKind::Multidisorder))]);
    let (mut decider, mut flows) = harness(&strategy, None);
    let mut resets = 0;
    for n in 0..9u16 {
        let sport = 41_000 + n;
        // SYN не виделось: имя приходит с первым ClientHello, сброс не отсечён.
        send(&mut decider, &mut flows, &bare_ack(sport, 100, 7), true, 0);
        send(&mut decider, &mut flows, &synack(sport, 6, 101), false, 1);
        let step = send(
            &mut decider,
            &mut flows,
            &hello(sport, 100, 7, WS_HOST),
            true,
            2,
        );
        if window_of(&step).is_some_and(|window| window.reset) {
            resets += 1;
        } else {
            // Девятый сброс за то же окно бюджета не проходит: воздействие ждёт.
            assert_eq!(n, 8);
            assert_eq!(chain_of(&step), Some((0, TLS, 0b1111, Some(1412), SMALL)));
        }
    }
    assert_eq!(resets, 8);
    // Через десять секунд бюджет новый.
    send(
        &mut decider,
        &mut flows,
        &bare_ack(41_100, 100, 7),
        true,
        10_200,
    );
    send(
        &mut decider,
        &mut flows,
        &synack(41_100, 6, 101),
        false,
        10_201,
    );
    assert!(
        window_of(&send(
            &mut decider,
            &mut flows,
            &hello(41_100, 100, 7, WS_HOST),
            true,
            10_202
        ))
        .is_some_and(|window| window.reset)
    );
}

#[test]
fn reset_needs_the_servers_handshake_and_an_unsigned_hello() {
    let strategy = strategy(vec![ws_profile(Action::new(ActionKind::Multidisorder))]);
    let (mut decider, mut flows) = harness(&strategy, None);
    // Без SYN-ACK нумерация сервера неизвестна: сброс ждёт, воздействие остаётся.
    send(&mut decider, &mut flows, &bare_ack(42_000, 100, 7), true, 0);
    let step = send(
        &mut decider,
        &mut flows,
        &hello(42_000, 100, 7, WS_HOST),
        true,
        1,
    );
    assert_eq!(chain_of(&step), Some((0, TLS, 0b1111, None, SMALL)));
    send(&mut decider, &mut flows, &synack(42_000, 6, 101), false, 2);
    // Подписанный ClientHello (MD5 signature) подставной сброс не получает.
    let mut signed = testutil::option(19, &[0xAB; 16]);
    signed.extend_from_slice(&[1, 1]);
    let mut options = testutil::data_options(7_200_904, 1_680_959_323);
    options.extend_from_slice(&signed);
    let bytes = testutil::tcp_ipv4_options(
        CLIENT,
        GOOGLE,
        42_000,
        443,
        100,
        7,
        TCP_ACK | TCP_PSH,
        255,
        &options,
        &client_hello(WS_HOST),
    );
    let step = send(&mut decider, &mut flows, &bytes, true, 3);
    assert!(window_of(&step).is_some_and(|window| !window.reset));

    // SYN с подписью не отдаёт множитель: после данных окно не умножается.
    let mut options = testutil::syn_options(1460, 8, 7_200_887, 0);
    options.extend_from_slice(&signed);
    let bytes = testutil::tcp_ipv4_options(
        CLIENT,
        GOOGLE,
        42_100,
        443,
        300,
        0,
        TCP_SYN,
        65535,
        &options,
        &[],
    );
    let step = send(&mut decider, &mut flows, &bytes, true, 4);
    assert_eq!(
        chain_of(&step),
        Some((0, Empty, 0b0110, Some(1460), edit(Some(1), Some(1), false)))
    );
    send(&mut decider, &mut flows, &synack(42_100, 6, 301), false, 5);
    send(
        &mut decider,
        &mut flows,
        &hello(42_100, 301, 7, WS_HOST),
        true,
        6,
    );
    let step = send(
        &mut decider,
        &mut flows,
        &bare_ack(42_100, 301 + client_hello(WS_HOST).len() as u32, 9),
        true,
        7,
    );
    assert_eq!(
        step.action,
        Decision::Pass,
        "множителя нет — окно не трогается"
    );
}

#[test]
fn cached_hostname_selects_the_profile_for_a_new_flow() {
    let mut main = strategy(vec![ws_profile(Action::new(ActionKind::Multidisorder))]);
    main.ipcache_lifetime = Some(60);
    let (mut decider, mut flows) = harness(&main, None);
    // Первый поток к адресу назвал хост в ClientHello — без SYN и сброса (SYN-ACK не виделся).
    send(&mut decider, &mut flows, &bare_ack(43_000, 100, 7), true, 0);
    let step = send(
        &mut decider,
        &mut flows,
        &hello(43_000, 100, 7, WS_HOST),
        true,
        1,
    );
    assert_eq!(chain_of(&step), Some((0, TLS, 0b1111, None, SMALL)));
    // Новый поток к тому же адресу узнаёт имя на SYN — пока запись жива.
    assert_eq!(
        chain_of(&send(
            &mut decider,
            &mut flows,
            &syn(43_001, 2000),
            true,
            59_999
        )),
        Some((0, Empty, 0b0110, Some(1460), edit(Some(1), Some(1), false)))
    );
    // Срок жизни вышел — SYN снова без имени.
    assert_eq!(
        send(&mut decider, &mut flows, &syn(43_002, 3000), true, 60_001).action,
        Decision::Pass
    );
}

#[test]
fn a_named_request_replaces_the_cached_hostname() {
    // Одному адресу — несколько имён: остаётся последнее найденное, и профиль
    // подбирается заново, как в zapret2.
    let strategy = strategy(vec![ws_profile(Action::new(ActionKind::Multidisorder))]);
    let (mut decider, mut flows) = harness(&strategy, None);
    send(&mut decider, &mut flows, &bare_ack(44_000, 100, 7), true, 0);
    send(
        &mut decider,
        &mut flows,
        &hello(44_000, 100, 7, WS_HOST),
        true,
        1,
    );
    // SYN нового потока подобрал профиль по кэшу…
    assert!(
        chain_of(&send(
            &mut decider,
            &mut flows,
            &syn(44_001, 2000),
            true,
            10
        ))
        .is_some_and(|(_, _, active, _, _)| active == 0b0110)
    );
    // …а ClientHello назвал другой хост: профиля нет, и кэш теперь хранит новое имя.
    assert_eq!(
        send(
            &mut decider,
            &mut flows,
            &hello(44_001, 2001, 7, "www.example.com"),
            true,
            11
        )
        .action,
        Decision::Pass
    );
    assert_eq!(
        send(&mut decider, &mut flows, &syn(44_002, 3000), true, 12).action,
        Decision::Pass
    );
}

#[test]
fn syndata_gets_the_syn_of_a_later_connection_by_cached_name() {
    // ALT5: с кэшем адресов профиль по хостлисту известен на SYN — `syndata` срабатывает.
    let strategy = strategy(vec![
        ws_profile(Action::new(ActionKind::Multidisorder)),
        profile(
            "Domain TLS",
            Proto::Tcp,
            &[443],
            Some("discord.com\n"),
            None,
            kinds(&[ActionKind::Syndata]),
        ),
    ]);
    let (mut decider, mut flows) = harness(&strategy, None);
    assert_eq!(
        send(&mut decider, &mut flows, &syn(45_000, 1000), true, 0).action,
        Decision::Pass
    );
    assert_eq!(
        chain_of(&send(
            &mut decider,
            &mut flows,
            &hello(45_000, 1001, 7, "discord.com"),
            true,
            1
        )),
        Some((1, TLS, 0b1, Some(1460), WindowEdit::default()))
    );
    let probe = send(&mut decider, &mut flows, &syn(45_001, 2000), true, 1000);
    eprintln!("cache: {:?}", decider.ipcache.as_ref().map(|c| c.len()));
    assert_eq!(
        chain_of(&probe),
        Some((1, Empty, 0b1, Some(1460), WindowEdit::default()))
    );
}

#[test]
fn compensation_follows_the_servers_scaling_and_skips_full_windows() {
    let strategy = strategy(vec![ws_profile(Action::new(ActionKind::Multidisorder))]);
    let (mut decider, mut flows) = harness(&strategy, None);
    let len = client_hello(WS_HOST).len() as u32;
    // Сервер без Window Scale: окно клиента не умножается.
    send(&mut decider, &mut flows, &syn(46_000, 1000), true, 0);
    send(
        &mut decider,
        &mut flows,
        &synack_scaled(46_000, 5000, 1001, None),
        false,
        1,
    );
    send(
        &mut decider,
        &mut flows,
        &hello(46_000, 1001, 5001, WS_HOST),
        true,
        2,
    );
    assert_eq!(
        send(
            &mut decider,
            &mut flows,
            &bare_ack(46_000, 1001 + len, 5003),
            true,
            3
        )
        .action,
        Decision::Pass
    );
    // SYN с множителем 1: состояния умножения нет, а множитель в опции не растёт.
    assert_eq!(
        chain_of(&send(
            &mut decider,
            &mut flows,
            &syn_scaled(46_001, 2000, 1),
            true,
            10
        )),
        Some((0, Empty, 0b0110, Some(1460), edit(Some(1), None, false)))
    );
    send(
        &mut decider,
        &mut flows,
        &synack(46_001, 6000, 2001),
        false,
        11,
    );
    send(
        &mut decider,
        &mut flows,
        &hello(46_001, 2001, 6001, WS_HOST),
        true,
        12,
    );
    assert_eq!(
        send(
            &mut decider,
            &mut flows,
            &bare_ack(46_001, 2001 + len, 6003),
            true,
            13
        )
        .action,
        Decision::Pass
    );
    // Окно 0 и 65535 не трогается; RST и SYN в умножении не участвуют.
    send(&mut decider, &mut flows, &syn(46_002, 3000), true, 20);
    send(
        &mut decider,
        &mut flows,
        &synack(46_002, 7000, 3001),
        false,
        21,
    );
    send(
        &mut decider,
        &mut flows,
        &hello(46_002, 3001, 7001, WS_HOST),
        true,
        22,
    );
    for (flags, window) in [(TCP_ACK, 0), (TCP_ACK, 65535), (TCP_ACK | TCP_RST, 255)] {
        let bytes = data_packet(46_002, 3001 + len, 7003, flags, window, &[]);
        assert_eq!(
            send(&mut decider, &mut flows, &bytes, true, 23).action,
            Decision::Pass,
            "флаги {flags:#04x}, окно {window}"
        );
    }
}

#[test]
fn without_window_edits_empty_packets_stay_out_of_the_count() {
    // Предел `-n2` без правок окна: SYN — первый пакет, пустые ACK не перехватываются
    // и не считаются, ClientHello — второй.
    let limited = || {
        tuned(ActionKind::Multidisorder, |action| {
            action.standard.out_range = range("-n2")
        })
    };
    let plain = strategy(vec![profile(
        "ютуб",
        Proto::Tcp,
        &[443],
        Some("googlevideo.com\n"),
        None,
        vec![limited()],
    )]);
    let (mut decider, mut flows) = harness(&plain, None);
    assert_eq!(
        send(&mut decider, &mut flows, &syn(47_000, 1000), true, 0).action,
        Decision::Pass
    );
    assert_eq!(
        send(
            &mut decider,
            &mut flows,
            &bare_ack(47_000, 1001, 7),
            true,
            1
        )
        .action,
        Decision::Pass
    );
    // SYN-ACK без правок окна двигку не нужен: MSS остаётся клиентским.
    send(&mut decider, &mut flows, &synack(47_000, 6, 1001), false, 2);
    assert_eq!(
        chain_of(&send(
            &mut decider,
            &mut flows,
            &hello(47_000, 1001, 7, WS_HOST),
            true,
            3
        )),
        Some((0, TLS, 0b1, Some(1460), WindowEdit::default()))
    );
    // С правками окна пустые ACK считаются: ClientHello — третий пакет, за пределом.
    // Имя в кэше назвал раньше другой поток — SYN сразу с профилем.
    let window = strategy(vec![ws_profile(limited())]);
    let (mut decider, mut flows) = harness(&window, None);
    send(&mut decider, &mut flows, &bare_ack(47_050, 100, 7), true, 0);
    send(
        &mut decider,
        &mut flows,
        &hello(47_050, 100, 7, WS_HOST),
        true,
        1,
    );
    send(&mut decider, &mut flows, &syn(47_100, 1000), true, 2);
    send(&mut decider, &mut flows, &synack(47_100, 6, 1001), false, 3);
    send(
        &mut decider,
        &mut flows,
        &bare_ack(47_100, 1001, 7),
        true,
        4,
    );
    assert_eq!(
        chain_of(&send(
            &mut decider,
            &mut flows,
            &hello(47_100, 1001, 7, WS_HOST),
            true,
            5
        )),
        Some((0, TLS, 0b0110, Some(1412), SMALL))
    );
}

// --- Смена стратегии -------------------------------------------------------------

#[test]
fn swapped_strategy_keeps_old_flows_and_serves_new_flows_by_new_lists() {
    let listed = |hosts: &str| {
        strategy(vec![profile(
            "по хостлисту",
            Proto::Tcp,
            &[443],
            Some(hosts),
            None,
            kinds(&[ActionKind::Fake]),
        )])
    };
    let (mut decider, mut flows) = harness(&listed("example.com"), None);
    // Хоста нет в листе: поток остаётся без профиля.
    let hello = client_hello("added.org");
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(51_000, 443, 7, &hello),
        true,
        1_000,
    );
    assert_eq!(hit(&step), None);

    // Лист перечитали: хост появился.
    decider.swap(Arc::new(listed("example.com\nadded.org")));
    // Новый поток обрабатывается по новому листу…
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(51_001, 443, 7, &hello),
        true,
        1_001,
    );
    assert_eq!(hit(&step), Some((0, TLS)));
    // …а поток, решённый по прежнему листу, доживает с этим решением.
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(51_000, 443, 7 + hello.len() as u32, &hello),
        true,
        1_002,
    );
    assert_eq!(hit(&step), None);

    // Хост убрали из листа: новый поток остаётся без профиля.
    decider.swap(Arc::new(listed("example.com")));
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(51_002, 443, 7, &hello),
        true,
        1_003,
    );
    assert_eq!(hit(&step), None);
    // Поток с профилем доживает с ним: номер профиля в новой версии тот же.
    let step = send(
        &mut decider,
        &mut flows,
        &tcp(51_001, 443, 7 + hello.len() as u32, &hello),
        true,
        1_004,
    );
    assert_eq!(hit(&step), Some((0, TLS)));
}
