//! Сверка раскладки движка со снимками оригинала — файлы `tests/fixtures/zapret2`.
//!
//! Каждый файл — стратегия движка с одним профилем и вслед за ней `[request]`
//! (запрос клиента) и `[[packet]]` — то, что запрет 2.0.0 положил в провод на
//! этот запрос. Снимки сняты в госте стенда и разобраны `stand/wire/layout.py`.
//! Запрос прогоняется через сборку серии, и каждый пакет сверяется со снимком:
//! нагрузка побайтово (кроме случайных байтов), номер, подтверждение, флаги,
//! окно, TTL, `ip_id`, порядок опций TCP и таймштамп; у датаграмм UDP —
//! нагрузка, TTL, `ip_id` и контрольные суммы.

use super::*;
use crate::config::IpIdMode;
use crate::desync;
use crate::packet::TCP_PSH;
use crate::strategy::Strategy;
use crate::testutil;
use crate::toml::{Entry, Table, Value};
use std::path::Path;

const CLIENT: [u8; 4] = [10, 0, 0, 2];
const SERVER: [u8; 4] = [1, 2, 3, 4];
/// Номер последовательности запроса.
const ORIGIN: u32 = 1_000_000;
/// Подтверждение запроса (ISN сервера + 1).
const PEER: u32 = 2_000_000;
const TSECR: u32 = 3_000_000;

/// Пакет снимка: всё относительно запроса.
/// Пакет снимка: всё относительно запроса. У датаграммы UDP есть только
/// `ttl`, `ip_id` и нагрузка.
struct Sent {
    seq: Option<i64>,
    ack: Option<i64>,
    flags: u8,
    win: u16,
    ttl: u8,
    ip_id: u16,
    options: Vec<String>,
    ts: Option<i64>,
    payload: Vec<u8>,
}

struct Wire {
    strategy: Strategy,
    request: Vec<u8>,
    kind: PayloadKind,
    udp: bool,
    flags: u8,
    win: u16,
    ttl: u8,
    ip_id: u16,
    ts: Option<u32>,
    /// Оригинал отброшен (запрос заменён серией) или проходит вслед за ней.
    drop: bool,
    mss: Option<u16>,
    segments: Vec<usize>,
    packets: Vec<Sent>,
}

/// Строковое поле таблицы снимка.
fn field<'a>(table: &'a Table, key: &str) -> &'a str {
    table
        .get(key)
        .and_then(Entry::as_value)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("в снимке нет «{key}»"))
}

fn int(table: &Table, key: &str) -> i64 {
    optional_int(table, key).unwrap_or_else(|| panic!("в снимке нет числа «{key}»"))
}

fn optional_int(table: &Table, key: &str) -> Option<i64> {
    table
        .get(key)
        .and_then(Entry::as_value)
        .and_then(Value::as_int)
}

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len() % 2 == 0, "hex чётной длины");
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn bits(letters: &str) -> u8 {
    letters
        .bytes()
        .map(|letter| match letter {
            b'S' => 0x02,
            b'A' => 0x10,
            b'P' => TCP_PSH,
            b'F' => 0x01,
            b'R' => 0x04,
            b'U' => 0x20,
            other => panic!("неизвестный флаг «{}»", other as char),
        })
        .fold(0, |flags, bit| flags | bit)
}

/// Виды опций TCP в порядке следования — как их называет снимок.
fn option_kinds(bytes: &[u8], at: usize) -> Vec<String> {
    let end = at + usize::from((bytes[at + 12] >> 4) * 4);
    let mut options = Vec::new();
    let mut cursor = at + 20;
    while cursor < end && bytes[cursor] != 0 {
        let (kind, length) = match bytes[cursor] {
            1 => (1, 1),
            kind => (kind, usize::from(bytes[cursor + 1]).max(2)),
        };
        options.push(match kind {
            1 => "NOP".to_owned(),
            2 => "MSS".to_owned(),
            3 => "WS".to_owned(),
            4 => "SACKP".to_owned(),
            5 => "SACK".to_owned(),
            8 => "TS".to_owned(),
            19 => "MD5".to_owned(),
            other => format!("K{other}"),
        });
        cursor += length;
    }
    options
}

fn load(path: &Path) -> (String, Wire) {
    let text = std::fs::read_to_string(path).unwrap();
    let name = path.file_name().unwrap().to_string_lossy().into_owned();
    let root = crate::toml::parse(&text).unwrap();
    let request = root.table("request").unwrap();
    let udp = request.get("flags").is_none();
    let kind = match field(request, "kind") {
        "tls_client_hello" => PayloadKind::TlsClientHello,
        "quic_initial" => PayloadKind::QuicInitial,
        other => panic!("неизвестный вид нагрузки «{other}»"),
    };
    let flags = request
        .get("flags")
        .map(|_| bits(field(request, "flags")))
        .unwrap_or(0);
    let packets = root
        .tables("packet")
        .iter()
        .map(|table| Sent {
            seq: optional_int(table, "seq"),
            ack: optional_int(table, "ack"),
            flags: request
                .get("flags")
                .map(|_| bits(field(table, "flags")))
                .unwrap_or(0),
            win: optional_int(table, "win")
                .map(|win| u16::try_from(win).unwrap())
                .unwrap_or(0),
            ttl: u8::try_from(int(table, "ttl")).unwrap(),
            ip_id: u16::try_from(int(table, "ip_id")).unwrap(),
            options: if udp {
                Vec::new()
            } else {
                field(table, "options")
                    .split(' ')
                    .map(str::to_owned)
                    .collect()
            },
            ts: optional_int(table, "ts"),
            payload: unhex(field(table, "payload")),
        })
        .collect();
    let segments = request
        .get("segments")
        .and_then(Entry::as_value)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| match item {
                    Value::Int(size) => usize::try_from(*size).ok(),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let wire = Wire {
        strategy: Strategy::parse(&text, Path::new("."), None).unwrap(),
        request: unhex(field(request, "payload")),
        kind,
        udp,
        flags,
        win: optional_int(request, "win")
            .map(|win| u16::try_from(win).unwrap())
            .unwrap_or(0),
        ttl: u8::try_from(int(request, "ttl")).unwrap(),
        ip_id: u16::try_from(int(request, "ip_id")).unwrap(),
        ts: optional_int(request, "ts").map(|ts| u32::try_from(ts).unwrap()),
        drop: request
            .get("drop")
            .and_then(Entry::as_value)
            .and_then(Value::as_bool)
            .unwrap(),
        mss: optional_int(request, "mss").map(|mss| u16::try_from(mss).unwrap()),
        segments,
        packets,
    };
    (name, wire)
}

/// Пакет запроса (или его первый сегмент) с заголовками из снимка.
fn request_packet(wire: &Wire, payload: &[u8], seq: u32) -> Vec<u8> {
    if wire.udp {
        let mut bytes = testutil::udp_ipv4(CLIENT, SERVER, 5000, 443, payload);
        bytes[4..6].copy_from_slice(&wire.ip_id.to_be_bytes());
        bytes[8] = wire.ttl;
        testutil::fix_checksums(&mut bytes);
        return bytes;
    }
    let psh = wire.flags & TCP_PSH != 0;
    let mut bytes = match wire.ts {
        Some(ts) => testutil::tcp_ipv4_with_timestamp(
            CLIENT, SERVER, 51_000, 443, seq, ts, TSECR, psh, payload,
        ),
        None => testutil::tcp_ipv4(CLIENT, SERVER, 51_000, 443, seq, psh, payload),
    };
    bytes[4..6].copy_from_slice(&wire.ip_id.to_be_bytes());
    bytes[8] = wire.ttl;
    let at = 20;
    bytes[at + 8..at + 12].copy_from_slice(&PEER.to_be_bytes());
    bytes[at + 13] = wire.flags;
    bytes[at + 14..at + 16].copy_from_slice(&wire.win.to_be_bytes());
    testutil::fix_checksums(&mut bytes);
    bytes
}

/// Диапазоны случайных байтов в нагрузке фейка данной длины: `rnd` заполняет
/// поле `random` заготовки (байты 11..43), а чужое имя длиннее шаблона
/// начинается со случайной метки.
fn random_ranges(strategy: &Strategy, request: &[u8]) -> Vec<(usize, Vec<(usize, usize)>)> {
    let mut out = Vec::new();
    for action in &strategy.profiles[0].actions {
        match action.kind {
            ActionKind::Fake if action.args.tls_mod.rnd => {
                for blob in &action.args.blobs {
                    out.push((blob.len(), vec![(11, 43)]));
                }
            }
            ActionKind::Hostfakesplit => {
                let Some((_, len)) = desync::host_span(request, L7::Tls) else {
                    continue;
                };
                let label = match action.args.host.as_deref() {
                    Some(template) if len > template.len() + 1 => Some(len - template.len() - 1),
                    Some(_) => None,
                    None if len >= 7 => Some(len - 4),
                    None => None,
                };
                if let Some(label) = label {
                    out.push((len, vec![(0, label)]));
                }
            }
            _ => {}
        }
    }
    out
}

fn check(path: &Path) {
    let (name, wire) = load(path);
    let actions = &wire.strategy.profiles[0].actions;
    let ranges = random_ranges(&wire.strategy, &wire.request);
    // Запрос одним сегментом или собранный из сегментов: заголовки — первого сегмента.
    let first = wire.segments.first().copied().unwrap_or(wire.request.len());
    let bytes = request_packet(&wire, &wire.request[..first], ORIGIN);
    let chain = Chain {
        kind: wire.kind,
        udp: wire.udp,
        // MSS потока — как у оригинала: меньший из MSS клиента и сервера. На
        // ходу движок пока знает только MSS клиента из SYN (этап 4 — SYN-ACK).
        mss: wire.mss,
        active: 0,
        request: if wire.segments.is_empty() {
            None
        } else {
            Some(&wire.request[..])
        },
    };
    let pkt = Packet::parse(&bytes).unwrap();
    // Первому пакету запроса предел не мешает; вид нагрузки отбирает воздействия
    // так же, как это делает решатель.
    let mut chain = chain;
    chain.active = actions
        .iter()
        .enumerate()
        .filter(|(_, action)| action.standard.payload.allows(wire.kind))
        .fold(0, |mask, (index, _)| mask | (1 << index));
    let mut rng = Rng::new(5);
    let mut scratch = [0u8; 4096];
    let mut pattern = [0u8; crate::decide::ASSEMBLY_MAX];
    let series = build_series(actions, &chain, &pkt, &mut rng, &mut scratch, &mut pattern);
    assert!(!series.broken && !series.skipped, "{name}: серия собрана");

    let mut built = Vec::new();
    for (bytes, repeats, fake) in &series.packets {
        for _ in 0..*repeats {
            built.push((bytes.as_slice(), *fake));
        }
    }
    let passed = !wire.drop;
    if passed {
        assert!(
            wire.packets
                .last()
                .is_some_and(|last| last.payload == wire.request),
            "{name}: последний пакет снимка — сам запрос"
        );
    }
    assert_eq!(
        series.split, wire.drop,
        "{name}: запрос отброшен или проходит"
    );
    assert_eq!(
        built.len(),
        wire.packets.len() - usize::from(passed),
        "{name}: число пакетов"
    );

    // `ip_id=zero` на проводе заменяет Windows своим счётчиком — сверять не с чем.
    let numbered = actions
        .iter()
        .any(|action| action.standard.ip_id != IpIdMode::Zero);
    for (index, ((bytes, fake), want)) in built.iter().zip(&wire.packets).enumerate() {
        let label = format!("{name}, пакет {index}");
        let pkt = Packet::parse(bytes).unwrap();
        if !wire.udp {
            let tcp = pkt.tcp().unwrap();
            assert_eq!(
                i64::from(tcp.seq) - i64::from(ORIGIN),
                want.seq.unwrap(),
                "{label}: номер последовательности"
            );
            if let Some(ack) = want.ack {
                assert_eq!(
                    i64::from(tcp.ack) - i64::from(PEER),
                    ack,
                    "{label}: подтверждение"
                );
            }
            assert_eq!(tcp.flags, want.flags, "{label}: флаги");
            let at = pkt.transport;
            assert_eq!(
                u16::from_be_bytes([bytes[at + 14], bytes[at + 15]]),
                want.win,
                "{label}: окно"
            );
            assert_eq!(option_kinds(bytes, at), want.options, "{label}: опции TCP");
            if let (Some(ts), Some(want)) = (desync::tcp_tsval(&pkt), want.ts) {
                assert_eq!(
                    i64::from(ts) - i64::from(wire.ts.unwrap()),
                    want,
                    "{label}: таймштамп"
                );
            }
        }
        assert_eq!(bytes[8], want.ttl, "{label}: TTL");
        if numbered {
            assert_eq!(
                u16::from_be_bytes([bytes[4], bytes[5]]),
                want.ip_id,
                "{label}: ip_id"
            );
        }
        assert!(
            testutil::checksums_valid(bytes),
            "{label}: контрольные суммы"
        );
        let got = pkt.payload();
        assert_eq!(got.len(), want.payload.len(), "{label}: длина нагрузки");
        let random = fake
            .then(|| ranges.iter().find(|(len, _)| *len == got.len()))
            .flatten()
            .map(|(_, ranges)| ranges.as_slice())
            .unwrap_or(&[]);
        for (at, (got, want)) in got.iter().zip(&want.payload).enumerate() {
            if random.iter().any(|&(from, to)| from <= at && at < to) {
                continue;
            }
            assert_eq!(got, want, "{label}: байт {at} нагрузки");
        }
    }
}

#[test]
fn series_match_the_originals_wire_layout() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/zapret2");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "toml"))
        .collect();
    files.sort();
    assert_eq!(files.len(), 10, "снимки оригинала 2.0.0");
    for path in &files {
        check(path);
    }
}
