//! Сверка раскладки движка со снимками оригинала — файлы `tests/fixtures/zapret2`.
//!
//! Каждый файл — стратегия движка с одним профилем и вслед за ней снимок
//! провода, снятый в госте стенда и разобранный `stand/wire/layout.py`.
//!
//! * `[request]` и `[[packet]]` — один запрос клиента и то, что запрет 2.0.0
//!   положил в провод на него. Запрос прогоняется через сборку серии, и каждый
//!   пакет сверяется со снимком: нагрузка побайтово (кроме случайных байтов),
//!   номер, подтверждение, флаги, окно, TTL, `ip_id`, порядок опций TCP и
//!   таймштамп; у датаграмм UDP — нагрузка, TTL, `ip_id` и контрольные суммы.
//! * `[[round]]` — поток из нескольких датаграмм UDP: каждая проходит через
//!   решающий и сборку серии, как в воркере. Так сверяются пределы (`-n3`) и
//!   сборка ClientHello из двух Initial.
//! * `[[flow]]` — поток Youtube WS целиком (`stand/wire/youtube_ws.py`): два
//!   соединения к одному адресу. Первое оригинал сбрасывает подставными RST, во
//!   втором переписаны окно и множитель клиента. Каждый входной пакет
//!   (`[flow.stream.in]`) проходит через решающий, и всё, что уйдёт в провод и
//!   в свой стек (`[[flow.stream.out]]`), сверяется со снимком.
//!
//! Повторяющаяся нагрузка записана в снимок один раз (`same = N`).

use super::*;
use crate::config::IpIdMode;
use crate::desync;
use crate::flow::ADDR_LEN;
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

/// Пакет снимка: всё относительно запроса. У датаграммы UDP есть только
/// `ttl`, `ip_id` и нагрузка.
#[derive(Clone)]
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

/// Пакеты файла по порядку: `same` в снимке ссылается назад по этому списку.
struct Packets {
    sent: Vec<Sent>,
    same: Vec<Option<usize>>,
}

impl Packets {
    fn new() -> Self {
        Self {
            sent: Vec::new(),
            same: Vec::new(),
        }
    }

    /// Добавляет таблицы `[[packet]]` файла; возвращает номер первой из них.
    fn read(&mut self, tables: &[Table], udp: bool) -> usize {
        let start = self.sent.len();
        for table in tables {
            self.sent.push(Sent {
                seq: optional_int(table, "seq"),
                ack: optional_int(table, "ack"),
                flags: if udp { 0 } else { bits(field(table, "flags")) },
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
                payload: table
                    .get("payload")
                    .map(|_| unhex(field(table, "payload")))
                    .unwrap_or_default(),
            });
            self.same
                .push(optional_int(table, "same").map(|at| at as usize));
        }
        start
    }

    /// Подставляет нагрузки по ссылкам `same` и отдаёт пакеты.
    fn resolve(mut self) -> Vec<Sent> {
        for at in 0..self.sent.len() {
            if let Some(source) = self.same[at] {
                assert!(source < at, "same ссылается вперёд: {at} -> {source}");
                self.sent[at].payload = self.sent[source].payload.clone();
            }
        }
        self.sent
    }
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
    /// Вместо оригинала уходит датаграмма другой длины (`udplen`).
    replaced: bool,
    mss: Option<u16>,
    segments: Vec<usize>,
    packets: Vec<Sent>,
}

/// Раунд потока: датаграмма клиента и провод после неё.
struct Round {
    at: u64,
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    ttl: u8,
    ip_id: u16,
    request: Vec<u8>,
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

fn flag(table: &Table, key: &str) -> bool {
    table
        .get(key)
        .and_then(Entry::as_value)
        .and_then(Value::as_bool)
        .unwrap()
}

/// IPv4-адрес из снимка.
fn address(text: &str) -> [u8; 4] {
    let mut out = [0; 4];
    for (byte, part) in out.iter_mut().zip(text.split('.')) {
        *byte = part.parse().unwrap();
    }
    out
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

fn load(path: &Path) -> (String, Table, Strategy) {
    let text = std::fs::read_to_string(path).unwrap();
    let name = path.file_name().unwrap().to_string_lossy().into_owned();
    // Стратегия — начало файла: движок читает его как есть, таблицы снимка ей безразличны.
    let strategy = Strategy::parse(&text, Path::new("."), None).unwrap();
    let root = crate::toml::parse(&text).unwrap();
    (name, root, strategy)
}

fn load_single(path: &Path) -> (String, Wire) {
    let (name, root, strategy) = load(path);
    let request = root.table("request").unwrap();
    let udp = request.get("flags").is_none();
    let kind = match field(request, "kind") {
        "tls_client_hello" => PayloadKind::TlsClientHello,
        "quic_initial" => PayloadKind::QuicInitial,
        other => panic!("неизвестный вид нагрузки «{other}»"),
    };
    let mut packets = Packets::new();
    packets.read(root.tables("packet"), udp);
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
        strategy,
        request: unhex(field(request, "payload")),
        kind,
        udp,
        flags: request
            .get("flags")
            .map(|_| bits(field(request, "flags")))
            .unwrap_or(0),
        win: optional_int(request, "win")
            .map(|win| u16::try_from(win).unwrap())
            .unwrap_or(0),
        ttl: u8::try_from(int(request, "ttl")).unwrap(),
        ip_id: u16::try_from(int(request, "ip_id")).unwrap(),
        ts: optional_int(request, "ts").map(|ts| u32::try_from(ts).unwrap()),
        drop: flag(request, "drop"),
        replaced: request
            .get("replaced")
            .is_some_and(|_| flag(request, "replaced")),
        mss: optional_int(request, "mss").map(|mss| u16::try_from(mss).unwrap()),
        segments,
        packets: packets.resolve(),
    };
    (name, wire)
}

fn load_rounds(path: &Path) -> (String, Strategy, Vec<Round>) {
    let (name, root, strategy) = load(path);
    let mut packets = Packets::new();
    let mut rounds = Vec::new();
    let mut starts = Vec::new();
    for table in root.tables("round") {
        let request = table.table("request").unwrap();
        starts.push(packets.read(table.tables("packet"), true));
        rounds.push(Round {
            at: u64::try_from(int(table, "at")).unwrap(),
            src: address(field(request, "src")),
            dst: address(field(request, "dst")),
            sport: u16::try_from(int(request, "sport")).unwrap(),
            dport: u16::try_from(int(request, "dport")).unwrap(),
            ttl: u8::try_from(int(request, "ttl")).unwrap(),
            ip_id: u16::try_from(int(request, "ip_id")).unwrap(),
            request: unhex(field(request, "payload")),
            packets: Vec::new(),
        });
    }
    // Пакеты файла идут по раундам подряд: раунду достаётся его отрезок.
    let packets = packets.resolve();
    for (index, round) in rounds.iter_mut().enumerate() {
        let start = starts[index];
        let end = starts.get(index + 1).copied().unwrap_or(packets.len());
        round.packets = packets[start..end].to_vec();
    }
    (name, strategy, rounds)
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

/// Датаграмма раунда с заголовками из снимка.
fn datagram(round: &Round) -> Vec<u8> {
    let mut bytes = testutil::udp_ipv4(
        round.src,
        round.dst,
        round.sport,
        round.dport,
        &round.request,
    );
    bytes[4..6].copy_from_slice(&round.ip_id.to_be_bytes());
    bytes[8] = round.ttl;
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

/// Сгенерированные пакеты серии с повторами. `(байты, это фейк)`.
fn copies(series: &Series) -> Vec<(Vec<u8>, bool)> {
    let mut out = Vec::new();
    for (bytes, repeats, fake) in &series.packets {
        for _ in 0..*repeats {
            out.push((bytes.clone(), *fake));
        }
    }
    out
}

/// Что отправит воркер по решению на пакет `bytes` — без самой отправки.
fn emitted(
    label: &str,
    strategy: &Strategy,
    decision: &Decision,
    bytes: &[u8],
    rng: &mut Rng,
    scratch: &mut [u8],
    pattern: &mut [u8],
) -> Vec<(Vec<u8>, bool)> {
    let pkt = Packet::parse(bytes).unwrap();
    // Серия по цепочке профиля; у собранного блока остальные сегменты уходят
    // через ту же цепочку, где действуют только `send` и `udplen`.
    let (profile, chain, rest): (usize, Chain<'_>, &[Held]) = match decision {
        Decision::Pass => return vec![(bytes.to_vec(), false)],
        Decision::Hold => return Vec::new(),
        Decision::Chain {
            profile,
            kind,
            udp,
            mss,
            active,
            window,
        } => (
            *profile,
            Chain {
                kind: *kind,
                udp: *udp,
                mss: *mss,
                active: *active,
                request: None,
                window: *window,
                replay: false,
            },
            &[],
        ),
        Decision::Assembled {
            profile,
            kind,
            udp,
            mss,
            active,
            request,
            rest,
            window,
        } => (
            *profile,
            Chain {
                kind: *kind,
                udp: *udp,
                mss: *mss,
                active: *active,
                request: Some(request),
                window: *window,
                replay: false,
            },
            rest,
        ),
    };
    let actions = &strategy.profiles[profile].actions;
    let series = build_series(actions, &chain, &pkt, rng, scratch, pattern);
    assert!(!series.broken && !series.skipped, "{label}: серия собрана");
    let mut out = copies(&series);
    if !series.split {
        // Изменённый оригинал уходит вместо исходного.
        out.push((
            series.replaced.clone().unwrap_or_else(|| bytes.to_vec()),
            false,
        ));
        for held in rest {
            let pkt = Packet::parse(&held.bytes).unwrap();
            let replay = replay_series(actions, &chain, &pkt, rng, scratch, pattern);
            assert!(!replay.broken, "{label}: серия дальнего куска собрана");
            out.extend(copies(&replay));
            out.push((
                replay
                    .replaced
                    .clone()
                    .unwrap_or_else(|| held.bytes.clone()),
                false,
            ));
        }
    }
    out
}

/// Сверяет пакеты движка со снимком провода.
#[allow(clippy::too_many_arguments)]
fn assert_wire(
    name: &str,
    udp: bool,
    request_ts: Option<u32>,
    numbered: bool,
    ranges: &[(usize, Vec<(usize, usize)>)],
    out: &[(Vec<u8>, bool)],
    want: &[Sent],
) {
    assert_eq!(out.len(), want.len(), "{name}: число пакетов");
    for (index, ((bytes, fake), want)) in out.iter().zip(want).enumerate() {
        let label = format!("{name}, пакет {index}");
        let pkt = Packet::parse(bytes).unwrap();
        if !udp {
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
                    i64::from(ts) - i64::from(request_ts.unwrap()),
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

/// Один запрос: сборка серии по нему и сверка всего, что уйдёт в провод.
fn check_single(path: &Path) {
    let (name, wire) = load_single(path);
    let actions = &wire.strategy.profiles[0].actions;
    let ranges = random_ranges(&wire.strategy, &wire.request);
    // Запрос одним сегментом или собранный из сегментов: заголовки — первого сегмента.
    let first = wire.segments.first().copied().unwrap_or(wire.request.len());
    let bytes = request_packet(&wire, &wire.request[..first], ORIGIN);
    // Первому пакету запроса предел не мешает; вид нагрузки отбирает воздействия
    // так же, как это делает решатель.
    let active = actions
        .iter()
        .enumerate()
        .filter(|(_, action)| action.standard.payload.allows(wire.kind))
        .fold(0, |mask, (index, _)| mask | (1 << index));
    let chain = Chain {
        kind: wire.kind,
        udp: wire.udp,
        // MSS потока — как у оригинала: меньший из MSS клиента и сервера.
        mss: wire.mss,
        active,
        request: if wire.segments.is_empty() {
            None
        } else {
            Some(&wire.request[..])
        },
        window: WindowEdit::default(),
        replay: false,
    };
    let pkt = Packet::parse(&bytes).unwrap();
    let mut rng = Rng::new(5);
    let mut scratch = [0u8; 4096];
    let mut pattern = [0u8; crate::decide::ASSEMBLY_MAX];
    let series = build_series(actions, &chain, &pkt, &mut rng, &mut scratch, &mut pattern);
    assert!(!series.broken && !series.skipped, "{name}: серия собрана");
    assert_eq!(
        series.split, wire.drop,
        "{name}: запрос отброшен или проходит"
    );
    assert_eq!(
        series.replaced.is_some(),
        wire.replaced,
        "{name}: датаграмма другой длины вместо запроса"
    );
    // `ip_id=zero` на проводе заменяет Windows своим счётчиком — сверять не с чем.
    let numbered = actions
        .iter()
        .any(|action| action.standard.ip_id != IpIdMode::Zero);
    // Датаграмма другой длины уходит вместо оригинала, иначе — сам запрос.
    let original = series
        .replaced
        .clone()
        .unwrap_or_else(|| request_packet(&wire, &wire.request[..first], ORIGIN));
    let mut out = copies(&series);
    if !series.split {
        out.push((original, false));
    }
    assert_wire(
        &name,
        wire.udp,
        wire.ts,
        numbered,
        &ranges,
        &out,
        &wire.packets,
    );
}

/// Поток из нескольких датаграмм: каждая через решающий, как в воркере.
fn check_rounds(path: &Path) {
    let (name, strategy, rounds) = load_rounds(path);
    let mut decider = Decider::new(Arc::new(strategy.clone()), None);
    let mut flows = FlowTable::new(8);
    let mut rng = Rng::new(5);
    let mut scratch = [0u8; 4096];
    let mut pattern = [0u8; crate::decide::ASSEMBLY_MAX];
    // `ip_id=zero` на проводе заменяет Windows своим счётчиком — сверять не с чем.
    let numbered = strategy
        .profiles
        .iter()
        .flat_map(|profile| profile.actions.iter())
        .any(|action| action.standard.ip_id != IpIdMode::Zero);
    for (index, round) in rounds.iter().enumerate() {
        let label = format!("{name}, раунд {index}");
        let bytes = datagram(round);
        let pkt = Packet::parse(&bytes).unwrap();
        let step = decider.handle(&mut flows, &pkt, [0; ADDR_LEN], true, false, round.at);
        let mut out = Vec::new();
        for (held, decision) in &step.release {
            out.extend(emitted(
                &label,
                &strategy,
                decision,
                &held.bytes,
                &mut rng,
                &mut scratch,
                &mut pattern,
            ));
        }
        out.extend(emitted(
            &label,
            &strategy,
            &step.action,
            &bytes,
            &mut rng,
            &mut scratch,
            &mut pattern,
        ));
        assert_wire(&label, true, None, numbered, &[], &out, &round.packets);
    }
}

/// Соединение снимка потока: порт клиента, начальные номера и обмены с движком.
struct StreamFlow {
    sport: u16,
    client_isn: u32,
    server_isn: u32,
    streams: Vec<Stream>,
}

/// Обмен снимка потока: пакет, пришедший в движок, и что на него должно уйти.
struct Stream {
    at: u64,
    inbound: bool,
    input: StreamPacket,
    /// Пакет и признак «в свой стек»; иначе — в провод.
    out: Vec<(StreamPacket, bool)>,
}

/// Пакет снимка потока: номера относительно ISN клиента + 1 и ISN сервера + 1.
#[derive(Clone)]
struct StreamPacket {
    flags: u8,
    seq: i64,
    ack: Option<i64>,
    win: u16,
    options: Vec<String>,
    mss: Option<u16>,
    ws: Option<u8>,
    /// Timestamps: значение и эхо.
    ts: Option<(u32, u32)>,
    ttl: u8,
    /// Сверяется у пакетов, идущих от входного; у серии на проводе его
    /// (`ip_id=zero`) заменяет Windows своим счётчиком.
    ip_id: Option<u16>,
    payload: Vec<u8>,
}

/// Пакет снимка потока: обмены соединений, клиент и сервер провода.
type StreamFixture = (String, Strategy, [u8; 4], [u8; 4], Vec<StreamFlow>);

fn stream_packet(table: &Table) -> StreamPacket {
    let ts = table
        .get("ts")
        .and_then(Entry::as_value)
        .and_then(Value::as_array)
        .map(|items| {
            let pair: Vec<i64> = items.iter().filter_map(Value::as_int).collect();
            (
                u32::try_from(pair[0]).unwrap(),
                u32::try_from(pair[1]).unwrap(),
            )
        });
    StreamPacket {
        flags: bits(field(table, "flags")),
        seq: int(table, "seq"),
        ack: optional_int(table, "ack"),
        win: u16::try_from(int(table, "win")).unwrap(),
        options: match table.get("options") {
            Some(_) => field(table, "options")
                .split(' ')
                .map(str::to_owned)
                .collect(),
            None => Vec::new(),
        },
        mss: optional_int(table, "mss").map(|mss| u16::try_from(mss).unwrap()),
        ws: optional_int(table, "ws").map(|ws| u8::try_from(ws).unwrap()),
        ts,
        ttl: u8::try_from(int(table, "ttl")).unwrap(),
        ip_id: optional_int(table, "ip_id").map(|id| u16::try_from(id).unwrap()),
        payload: table
            .get("payload")
            .map(|_| unhex(field(table, "payload")))
            .unwrap_or_default(),
    }
}

fn load_streams(path: &Path) -> StreamFixture {
    let (name, root, strategy) = load(path);
    let wire = root.table("wire").unwrap();
    let client = address(field(wire, "client"));
    let server = address(field(wire, "server"));
    let mut flows = Vec::new();
    for table in root.tables("flow") {
        let mut streams = Vec::new();
        for stream in table.tables("stream") {
            let incoming = stream.table("in").unwrap();
            let input = stream_packet(incoming);
            let mut out: Vec<(StreamPacket, bool)> = Vec::new();
            for table in stream.tables("out") {
                let mut packet = stream_packet(table);
                // Нагрузка по ссылке: `true` — входного пакета, число — того out-пакета.
                match table.get("same").and_then(Entry::as_value) {
                    Some(Value::Bool(true)) => packet.payload = input.payload.clone(),
                    Some(Value::Int(at)) => {
                        let source = usize::try_from(*at).unwrap();
                        assert!(source < out.len(), "{name}: same ссылается вперёд");
                        packet.payload = out[source].0.payload.clone();
                    }
                    _ => {}
                }
                out.push((packet, field(table, "to") == "stack"));
            }
            streams.push(Stream {
                at: u64::try_from(int(stream, "at")).unwrap(),
                inbound: field(incoming, "dir") == "in",
                input,
                out,
            });
        }
        flows.push(StreamFlow {
            sport: u16::try_from(int(table, "sport")).unwrap(),
            client_isn: u32::try_from(int(table, "client_isn")).unwrap(),
            server_isn: u32::try_from(int(table, "server_isn")).unwrap(),
            streams,
        });
    }
    (name, strategy, client, server, flows)
}

/// Опции TCP по видам из снимка — со значениями пакета.
fn stream_options(packet: &StreamPacket) -> Vec<u8> {
    let mut options = Vec::new();
    for kind in &packet.options {
        match kind.as_str() {
            "NOP" => options.push(1),
            "MSS" => options.extend(testutil::option(2, &packet.mss.unwrap().to_be_bytes())),
            "WS" => options.extend(testutil::option(3, &[packet.ws.unwrap()])),
            "SACKP" => options.extend(testutil::option(4, &[])),
            "TS" => {
                let (tsval, tsecr) = packet.ts.unwrap();
                options.extend(testutil::option(
                    8,
                    &[tsval.to_be_bytes(), tsecr.to_be_bytes()].concat(),
                ));
            }
            other => panic!("в снимке потока нет опции «{other}»"),
        }
    }
    options
}

/// Пакет снимка потока в байтах: адреса и порты провода, номера — абсолютные.
fn stream_bytes(
    packet: &StreamPacket,
    inbound: bool,
    flow: &StreamFlow,
    client: [u8; 4],
    server: [u8; 4],
) -> Vec<u8> {
    let (src, dst) = if inbound {
        (server, client)
    } else {
        (client, server)
    };
    let (sport, dport) = if inbound {
        (443, flow.sport)
    } else {
        (flow.sport, 443)
    };
    let (own, peer) = if inbound {
        (flow.server_isn, flow.client_isn)
    } else {
        (flow.client_isn, flow.server_isn)
    };
    let mut bytes = testutil::tcp_ipv4_options(
        src,
        dst,
        sport,
        dport,
        own.wrapping_add(1).wrapping_add(packet.seq as u32),
        peer.wrapping_add(1)
            .wrapping_add(packet.ack.unwrap_or(0) as u32),
        packet.flags,
        packet.win,
        &stream_options(packet),
        &packet.payload,
    );
    bytes[4..6].copy_from_slice(&packet.ip_id.unwrap_or(0x1234).to_be_bytes());
    bytes[8] = packet.ttl;
    testutil::fix_checksums(&mut bytes);
    bytes
}

/// Значения опций TCP пакета: MSS, Window Scale, Timestamps.
fn option_values(bytes: &[u8], at: usize) -> (Option<u16>, Option<u8>, Option<(u32, u32)>) {
    let mut values = (None, None, None);
    let mut cursor = at + 20;
    let end = at + usize::from((bytes[at + 12] >> 4) * 4);
    while cursor < end && bytes[cursor] != 0 {
        let (kind, length) = match bytes[cursor] {
            1 => (1, 1),
            kind => (kind, usize::from(bytes[cursor + 1]).max(2)),
        };
        let body = if kind == 1 {
            &bytes[..0]
        } else {
            &bytes[cursor + 2..cursor + length]
        };
        match kind {
            2 if body.len() == 2 => values.0 = Some(u16::from_be_bytes([body[0], body[1]])),
            3 if !body.is_empty() => values.1 = Some(body[0]),
            8 if body.len() == 8 => {
                values.2 = Some((
                    u32::from_be_bytes(body[..4].try_into().unwrap()),
                    u32::from_be_bytes(body[4..].try_into().unwrap()),
                ));
            }
            _ => {}
        }
        cursor += length;
    }
    values
}

/// Что поставит в очередь воркер по решению на пакет потока: `(байты, в свой стек)`.
fn stream_sent(
    label: &str,
    strategy: &Strategy,
    decision: &Decision,
    bytes: &[u8],
    rng: &mut Rng,
    scratch: &mut [u8],
    pattern: &mut [u8],
) -> Vec<(Vec<u8>, bool)> {
    let (profile, chain): (usize, Chain<'_>) = match decision {
        Decision::Pass => return vec![(bytes.to_vec(), false)],
        Decision::Hold | Decision::Assembled { .. } => {
            panic!("{label}: сборка в потоке Youtube WS")
        }
        Decision::Chain {
            profile,
            kind,
            udp,
            mss,
            active,
            window,
        } => (
            *profile,
            Chain {
                kind: *kind,
                udp: *udp,
                mss: *mss,
                active: *active,
                request: None,
                window: *window,
                replay: false,
            },
        ),
    };
    let pkt = Packet::parse(bytes).unwrap();
    if chain.window.reset {
        // Подставной сброс: RST сервера в свой стек, затем RST+ACK клиента в провод.
        let mut out = Vec::new();
        for reverse in [true, false] {
            let len = desync::forged_reset(&pkt, scratch, reverse).unwrap();
            out.push((scratch[..len].to_vec(), reverse));
        }
        return out;
    }
    let series = build_series(
        &strategy.profiles[profile].actions,
        &chain,
        &pkt,
        rng,
        scratch,
        pattern,
    );
    assert!(
        !series.broken && !series.skipped && !series.dropped,
        "{label}: серия собрана"
    );
    let mut out = Vec::new();
    for (bytes, repeats, _) in &series.packets {
        for _ in 0..*repeats {
            out.push((bytes.clone(), false));
        }
    }
    if !series.split {
        // Правка окна уходит вместо исходного пакета.
        out.push((
            series.replaced.clone().unwrap_or_else(|| bytes.to_vec()),
            false,
        ));
    }
    out
}

/// Сверяет один пакет движка с пакетом снимка потока.
#[allow(clippy::too_many_arguments)]
fn assert_stream_packet(
    label: &str,
    bytes: &[u8],
    stack: bool,
    want: &StreamPacket,
    want_stack: bool,
    flow: &StreamFlow,
    client: [u8; 4],
    server: [u8; 4],
) {
    assert_eq!(stack, want_stack, "{label}: в свой стек или в провод");
    assert!(
        testutil::checksums_valid(bytes),
        "{label}: контрольные суммы"
    );
    // В свой стек идёт только RST сервера; всё остальное — от клиента.
    let from_client = bytes[12..16] == client;
    assert_eq!(from_client, !stack, "{label}: отправитель");
    let (src, dst) = if from_client {
        (client, server)
    } else {
        (server, client)
    };
    assert_eq!(&bytes[12..16], &src, "{label}: адрес отправителя");
    assert_eq!(&bytes[16..20], &dst, "{label}: адрес получателя");
    let (sport, dport) = if from_client {
        (flow.sport, 443)
    } else {
        (443, flow.sport)
    };
    let pkt = Packet::parse(bytes).unwrap();
    let tcp = pkt.tcp().unwrap();
    let at = pkt.transport;
    let port = |offset: usize| u16::from_be_bytes([bytes[at + offset], bytes[at + offset + 1]]);
    assert_eq!((port(0), port(2)), (sport, dport), "{label}: порты");
    let (own, peer) = if from_client {
        (flow.client_isn, flow.server_isn)
    } else {
        (flow.server_isn, flow.client_isn)
    };
    assert_eq!(
        i64::from(tcp.seq.wrapping_sub(own.wrapping_add(1)) as i32),
        want.seq,
        "{label}: номер последовательности"
    );
    if let Some(ack) = want.ack {
        assert_eq!(
            i64::from(tcp.ack.wrapping_sub(peer.wrapping_add(1)) as i32),
            ack,
            "{label}: подтверждение"
        );
    }
    assert_eq!(tcp.flags, want.flags, "{label}: флаги");
    assert_eq!(tcp.window, want.win, "{label}: окно");
    assert_eq!(option_kinds(bytes, at), want.options, "{label}: опции TCP");
    let (mss, ws, ts) = option_values(bytes, at);
    assert_eq!(mss, want.mss, "{label}: MSS");
    assert_eq!(ws, want.ws, "{label}: множитель окна");
    assert_eq!(ts, want.ts, "{label}: таймштампы");
    assert_eq!(bytes[8], want.ttl, "{label}: TTL");
    if let Some(id) = want.ip_id {
        assert_eq!(&bytes[4..6], &id.to_be_bytes(), "{label}: ip_id");
    }
    assert_eq!(pkt.payload(), want.payload, "{label}: нагрузка");
}

/// Поток Youtube WS: оба соединения через решающий, как в воркере.
fn check_streams(path: &Path) -> usize {
    let (name, strategy, client, server, flows) = load_streams(path);
    assert!(
        strategy.has_window(),
        "{name}: в стратегии есть правки окна"
    );
    let mut decider = Decider::new(Arc::new(strategy.clone()), None);
    let mut table = FlowTable::new(8);
    let mut rng = Rng::new(5);
    let mut scratch = [0u8; 4096];
    let mut pattern = [0u8; crate::decide::ASSEMBLY_MAX];
    let mut resets = 0;
    for (index, flow) in flows.iter().enumerate() {
        for (number, stream) in flow.streams.iter().enumerate() {
            let label = format!("{name}, соединение {index}, обмен {number}");
            let bytes = stream_bytes(&stream.input, stream.inbound, flow, client, server);
            let pkt = Packet::parse(&bytes).unwrap();
            let step = decider.handle(
                &mut table,
                &pkt,
                [0; ADDR_LEN],
                !stream.inbound,
                false,
                stream.at,
            );
            assert!(step.release.is_empty(), "{label}: без задержанных пакетов");
            let mut out = Vec::new();
            if stream.inbound {
                // Входящий пакет движок только смотрит: в стек он идёт сам.
                assert!(
                    matches!(step.action, Decision::Pass),
                    "{label}: входящий пакет проходит"
                );
            } else {
                out.extend(stream_sent(
                    &label,
                    &strategy,
                    &step.action,
                    &bytes,
                    &mut rng,
                    &mut scratch,
                    &mut pattern,
                ));
            }
            assert_eq!(out.len(), stream.out.len(), "{label}: число пакетов");
            for ((bytes, stack), (want, want_stack)) in out.iter().zip(&stream.out) {
                assert_stream_packet(
                    &label,
                    bytes,
                    *stack,
                    want,
                    *want_stack,
                    flow,
                    client,
                    server,
                );
                resets += usize::from(*stack);
            }
        }
    }
    resets
}

#[test]
fn series_match_the_originals_wire_layout() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/zapret2");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "toml"))
        // Потоки Youtube WS — отдельным тестом.
        .filter(|path| {
            !path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("ws-")
        })
        .collect();
    files.sort();
    assert_eq!(files.len(), 21, "снимки оригинала 2.0.0");
    for path in &files {
        if load(path).1.table("request").is_some() {
            check_single(path);
        } else {
            check_rounds(path);
        }
    }
}

#[test]
fn youtube_ws_matches_the_originals_wire() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/zapret2");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension().is_some_and(|ext| ext == "toml")
                && path
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("ws-")
        })
        .collect();
    files.sort();
    let names: Vec<_> = files
        .iter()
        .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        names,
        ["ws-disorder.toml", "ws-disorder2.toml", "ws-fake.toml"],
        "снимки Youtube WS"
    );
    for path in &files {
        // Первое соединение к адресу сбрасывается, второе — с правками окна.
        assert_eq!(
            check_streams(path),
            1,
            "{}: подставной сброс",
            path.display()
        );
    }
}
