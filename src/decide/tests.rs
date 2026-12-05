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
    Dht as DHT, Discord, HttpRequest as HTTP, QuicInitial as QUIC, Stun as STUN,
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

fn harness<'a>(strategy: &'a Strategy, autolist: Option<&'a AutoList>) -> (Decider<'a>, FlowTable) {
    (Decider::new(strategy, autolist), FlowTable::new(8))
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
    assert_eq!(
        step.action,
        Decision::Syndata {
            profile: 1,
            action: 1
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
    // Данные после SYN обрабатываются как обычно: SYN не закрепил за потоком профиль.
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
        Decision::Syndata {
            profile: 0,
            action: 0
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
