//! Настройки движка: перехват, шардирование, очереди; воздействие — вид,
//! стандартные аргументы и свои аргументы на языке zapret2. Значения задаёт
//! профиль стратегии, структура общая.

use crate::desync::MAX_SPLIT_PARTS;

/// Максимальный размер пачки приёма и отправки (`WINDIVERT_BATCH_MAX`).
pub const BATCH_MAX: usize = 255;

/// Больше шардов не заводим — как в образце `passthru` из набора WinDivert.
pub const MAX_SHARDS: usize = 64;

/// Больше воздействий в цепочке одного профиля не заводим: активные отмечаются
/// маской в 64 бита.
pub const MAX_ACTIONS: usize = 64;

/// Потолок повторов одного сгенерированного пакета (`repeats`).
pub const MAX_FAKES: usize = 16;
/// Потолок числа заготовок в одном воздействии.
pub const MAX_FAKE_FILES: usize = 8;
/// Потолок длины одной заготовки в байтах.
pub const MAX_FAKE_LEN: usize = 1500;
/// Потолок числа позиций разреза.
pub const MAX_SPLIT_POSITIONS: usize = MAX_SPLIT_PARTS - 1;
/// Потолок длины перекрытия первого сегмента.
pub const MAX_OVERLAP: usize = 1500;
/// Наименьший MTU, при котором перекрытие имеет смысл.
pub const MTU_MIN: usize = 576;

/// Диапазон портов назначения, включительно.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortRange {
    pub first: u16,
    pub last: u16,
}

impl PortRange {
    /// Один порт.
    pub const fn single(port: u16) -> Self {
        Self {
            first: port,
            last: port,
        }
    }

    /// Попадает ли порт в диапазон.
    pub fn contains(&self, port: u16) -> bool {
        self.first <= port && port <= self.last
    }

    /// Разбирает `443` или `1024-65535`.
    pub fn parse(text: &str) -> Option<Self> {
        let (first, last) = match text.split_once('-') {
            Some((first, last)) => (first.trim().parse().ok()?, last.trim().parse().ok()?),
            None => {
                let port = text.trim().parse().ok()?;
                (port, port)
            }
        };
        (first <= last).then_some(Self { first, last })
    }
}

impl std::fmt::Display for PortRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.first == self.last {
            write!(f, "{}", self.first)
        } else {
            write!(f, "{}-{}", self.first, self.last)
        }
    }
}

/// Что считается в пределе — `n`, `d` или `s` в записи zapret2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitKind {
    /// Номер пакета направления. SYN считается, пустой ACK — нет: оригинал его
    /// не перехватывает (`--wf-tcp-empty=0`).
    Packets,
    /// Номер пакета направления с данными.
    Data,
    /// Номер последовательности первого байта пакета относительно начала данных.
    Sequence,
}

/// Верхняя граница предела — включительная: воздействие действует, пока
/// счётчик направления не больше `value`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limit {
    pub kind: LimitKind,
    pub value: u32,
}

impl Limit {
    /// Разбирает `n4`, `d4`, `s100`; без буквы считается `n`.
    pub fn parse(text: &str) -> Option<Self> {
        let (kind, digits) = match text.as_bytes().first()? {
            b'n' => (LimitKind::Packets, &text[1..]),
            b'd' => (LimitKind::Data, &text[1..]),
            b's' => (LimitKind::Sequence, &text[1..]),
            _ => (LimitKind::Packets, text),
        };
        let value = digits.parse().ok()?;
        (value > 0).then_some(Self { kind, value })
    }
}

impl std::fmt::Display for Limit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match self.kind {
            LimitKind::Packets => 'n',
            LimitKind::Data => 'd',
            LimitKind::Sequence => 's',
        };
        write!(f, "{kind}{}", self.value)
    }
}

/// Предел воздействия по направлению — `--out-range` и `--in-range` zapret2:
/// на каких пакетах направления воздействие ещё исполняется.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Range {
    /// `a` — на любом; умолчание для направления запроса.
    Always,
    /// `x` — ни на каком; умолчание для направления ответа.
    Never,
    /// `-n4` — пока счётчик направления не больше границы.
    Before(Limit),
}

impl Range {
    /// Разбирает `a`, `x`, `-n4`, `-d4`, `-s100`.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        match text {
            "a" => Some(Self::Always),
            "x" => Some(Self::Never),
            // Нижняя граница и записи без дефиса (`n4`, `n2-`, `n2-m5`) — не предел.
            _ => Some(Self::Before(Limit::parse(text.strip_prefix('-')?)?)),
        }
    }

    /// Попадает ли пакет с такими счётчиками направления под предел.
    pub fn within(self, packets: u32, data: u32, seq: u32, seq0: u32) -> bool {
        match self {
            Self::Always => true,
            Self::Never => false,
            Self::Before(limit) => {
                let counter = match limit.kind {
                    LimitKind::Packets => packets,
                    LimitKind::Data => data,
                    LimitKind::Sequence => seq.wrapping_sub(seq0),
                };
                counter <= limit.value
            }
        }
    }

    /// Считает ли предел пакеты: тогда SYN нужно перехватывать, чтобы счёт
    /// начинался с единицы, как в оригинале.
    pub fn counts_packets(self) -> bool {
        matches!(
            self,
            Self::Before(Limit {
                kind: LimitKind::Packets,
                ..
            })
        )
    }
}

impl std::fmt::Display for Range {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Always => write!(f, "a"),
            Self::Never => write!(f, "x"),
            Self::Before(limit) => write!(f, "-{limit}"),
        }
    }
}

/// Вид нагрузки пакета — то, что движок узнал в его данных (`payload_type`
/// zapret2). Вид определяют по каждому пакету отдельно: у соединения TLS
/// первый ClientHello — `tls_client_hello`, следующие сегменты с данными —
/// «неизвестно».
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadKind {
    TlsClientHello,
    HttpRequest,
    QuicInitial,
    Discord,
    Stun,
    Wireguard,
    Dht,
    /// Данные есть, но узнать их не удалось.
    Unknown,
    /// Пакет без данных: SYN, пустой ACK.
    Empty,
}

impl PayloadKind {
    /// Все виды в том порядке, в каком они перечислены в файлах и отчётах.
    pub const ALL: [Self; 9] = [
        Self::TlsClientHello,
        Self::HttpRequest,
        Self::QuicInitial,
        Self::Discord,
        Self::Stun,
        Self::Wireguard,
        Self::Dht,
        Self::Unknown,
        Self::Empty,
    ];

    /// Имя вида в zapret2 — так оно пишется в файле стратегии.
    pub fn name(self) -> &'static str {
        match self {
            Self::TlsClientHello => "tls_client_hello",
            Self::HttpRequest => "http_req",
            Self::QuicInitial => "quic_initial",
            Self::Discord => "discord_ip_discovery",
            Self::Stun => "stun",
            Self::Wireguard => "wireguard",
            Self::Dht => "dht",
            Self::Unknown => "unknown",
            Self::Empty => "empty",
        }
    }

    /// Вид по имени zapret2.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == name)
    }

    /// Вид нагрузки датаграммы UDP по её протоколу прикладного уровня.
    pub fn from_l7(l7: crate::flow::L7) -> Self {
        use crate::flow::L7;
        match l7 {
            L7::Http => Self::HttpRequest,
            L7::Tls => Self::TlsClientHello,
            L7::Quic => Self::QuicInitial,
            L7::Discord => Self::Discord,
            L7::Stun => Self::Stun,
            L7::Wireguard => Self::Wireguard,
            L7::Dht => Self::Dht,
            L7::Unknown => Self::Unknown,
        }
    }

    /// Протокол прикладного уровня для отбора профиля (`--filter-l7`); `None` —
    /// у вида нет своего протокола (пустые пакеты).
    pub fn l7_filter(self) -> Option<crate::strategy::L7Filter> {
        use crate::strategy::L7Filter;
        Some(match self {
            Self::TlsClientHello => L7Filter::Tls,
            Self::HttpRequest => L7Filter::Http,
            Self::QuicInitial => L7Filter::Quic,
            Self::Discord => L7Filter::Discord,
            Self::Stun => L7Filter::Stun,
            Self::Wireguard | Self::Dht => return None,
            Self::Unknown => L7Filter::Unknown,
            Self::Empty => return None,
        })
    }

    const fn bit(self) -> u16 {
        1 << self as u8
    }
}

/// Список видов нагрузки, которым воздействие разрешено (`payload` в zapret2) —
/// маска битов [`PayloadKind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayloadFilter(u16);

impl PayloadFilter {
    /// `all` — любой вид, вместе с пустыми пакетами и «неизвестно».
    pub const ALL: Self = Self(0x1FF);
    /// `known` — всё, кроме «неизвестно» и пустых пакетов.
    pub const KNOWN: Self = Self(0x1FF & !(PayloadKind::Unknown.bit() | PayloadKind::Empty.bit()));
    /// Ни один вид.
    pub const NONE: Self = Self(0);

    /// Разбирает список через запятую: `tls_client_hello,http_req`, `all`, `known`.
    pub fn parse(text: &str) -> Option<Self> {
        let mut filter = Self::NONE;
        for name in text.split(',') {
            filter = filter.union(match name.trim() {
                "all" => Self::ALL,
                "known" => Self::KNOWN,
                name => Self(PayloadKind::parse(name)?.bit()),
            });
        }
        Some(filter)
    }

    /// Виды, разрешённые хотя бы одним из фильтров.
    pub fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Виды, разрешённые обоими фильтрами: фильтр профиля и фильтр самого
    /// воздействия в zapret2 действуют вместе.
    pub fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Разрешён ли вид.
    pub fn allows(self, kind: PayloadKind) -> bool {
        self.0 & kind.bit() != 0
    }

    pub fn is_all(self) -> bool {
        self.0 == Self::ALL.0
    }

    pub fn is_known(self) -> bool {
        self.0 == Self::KNOWN.0
    }

    /// Имена видов в порядке перечисления — для отчётов и сообщений об ошибке.
    pub fn names(self) -> Vec<&'static str> {
        PayloadKind::ALL
            .into_iter()
            .filter(|kind| self.allows(*kind))
            .map(PayloadKind::name)
            .collect()
    }
}

impl std::fmt::Display for PayloadFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_all() {
            write!(f, "all")
        } else if self.is_known() {
            write!(f, "known")
        } else if self.0 == 0 {
            write!(f, "none")
        } else {
            write!(f, "{}", self.names().join(","))
        }
    }
}

/// Логическое место в запросе, от которого отсчитывается позиция разреза.
///
/// Маркеры, привязанные к имени хоста, работают только там, где движок нашёл
/// имя; `sniext` — только в TLS; в остальных протоколах остаётся один вид
/// «смещение» — это [`SplitPos::after`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Marker {
    /// Начало метода HTTP.
    Method,
    /// Начало имени хоста.
    Host,
    /// Байт за последним байтом имени хоста.
    EndHost,
    /// Начало домена второго уровня в имени хоста.
    Sld,
    /// Середина домена второго уровня в имени хоста.
    MidSld,
    /// Байт за доменом второго уровня в имени хоста.
    EndSld,
    /// Начало данных расширения SNI в TLS: за двухбайтовыми полями вида и длины.
    SniExt,
}

impl Marker {
    const ALL: [Self; 7] = [
        Self::Method,
        Self::Host,
        Self::EndHost,
        Self::Sld,
        Self::MidSld,
        Self::EndSld,
        Self::SniExt,
    ];

    /// Маркер по имени — как в zapret.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|marker| marker.name() == name)
    }

    /// Имя маркера — как в zapret.
    pub fn name(self) -> &'static str {
        match self {
            Self::Method => "method",
            Self::Host => "host",
            Self::EndHost => "endhost",
            Self::Sld => "sld",
            Self::MidSld => "midsld",
            Self::EndSld => "endsld",
            Self::SniExt => "sniext",
        }
    }

    /// Имена всех маркеров — для сообщений об ошибке.
    pub fn names() -> impl Iterator<Item = &'static str> {
        Self::ALL.into_iter().map(Self::name)
    }
}

/// Позиция разреза: после `offset` байт от начала запроса (`marker` — `None`)
/// либо от логического места в запросе ([`Marker`]) со смещением `offset`:
/// `midsld`, `sniext+1`, `endhost-2`. Числовой маркер `N` режет после N байт.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SplitPos {
    pub marker: Option<Marker>,
    /// Смещение в байтах: от начала запроса для числа, от маркера — для маркера.
    pub offset: i32,
}

impl SplitPos {
    /// Позиция по маркеру без смещения.
    pub const fn at(marker: Marker) -> Self {
        Self {
            marker: Some(marker),
            offset: 0,
        }
    }

    /// Позиция числом: после `bytes` байт от начала запроса.
    pub const fn after(bytes: usize) -> Self {
        Self {
            marker: None,
            offset: bytes as i32,
        }
    }

    /// Разбирает `5`, `midsld`, `sniext+1`, `host-2`.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if let Ok(offset) = text.parse::<i32>() {
            // Ноль и отрицательные числа — не позиция: до первого байта не режут,
            // а отсчёт от конца zapret2 ведёт иначе.
            return (offset >= 1).then_some(Self::after(offset as usize));
        }
        let (name, offset) = match text.find(['+', '-']).filter(|&at| at > 0) {
            Some(at) => (&text[..at], text[at..].parse().ok()?),
            None => (text, 0),
        };
        Some(Self {
            marker: Some(Marker::parse(name)?),
            offset,
        })
    }

    /// Числовая позиция как смещение от начала запроса.
    pub fn absolute(self) -> Option<usize> {
        (self.marker.is_none() && self.offset >= 1).then_some(self.offset as usize)
    }
}

impl std::fmt::Display for SplitPos {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.marker {
            None => write!(f, "{}", self.offset),
            Some(marker) => match self.offset {
                0 => write!(f, "{}", marker.name()),
                offset => write!(f, "{}{offset:+}", marker.name()),
            },
        }
    }
}

/// Правки заготовки фейка TLS (`tls_mod` в zapret2): `rnd` и `dupsid` — на
/// каждый запрос, `sni=` — один раз при загрузке стратегии.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TlsFakeMod {
    /// `rnd`: случайные `random` и session id в ClientHello фейка.
    pub rnd: bool,
    /// `dupsid`: session id из ClientHello запроса — если той же длины.
    pub dup_sid: bool,
}

/// Режим `ip_id` сгенерированных пакетов (`ip_id` в zapret2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IpIdMode {
    /// `seq`: первый сгенерированный пакет обработки берёт `ip_id` оригинала,
    /// каждый следующий — на единицу больше; счёт общий для всей цепочки.
    #[default]
    Seq,
    /// `zero`: всем нули — Windows при отправке заменяет их своим номером.
    Zero,
    /// `rnd`: случайный номер.
    Rnd,
    /// `none`: как у оригинала.
    Keep,
}

impl IpIdMode {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "seq" => Some(Self::Seq),
            "zero" => Some(Self::Zero),
            "rnd" => Some(Self::Rnd),
            "none" => Some(Self::Keep),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Seq => "seq",
            Self::Zero => "zero",
            Self::Rnd => "rnd",
            Self::Keep => "none",
        }
    }
}

/// Вид воздействия — функция zapret2 в цепочке профиля.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionKind {
    /// Фейки перед запросом; запрос проходит.
    Fake,
    /// Разрез: части по порядку, оригинал отбрасывается.
    Multisplit,
    /// Разрез: части с последней.
    Multidisorder,
    /// Разрез, окружённый фейками из шаблона.
    Fakedsplit,
    /// Разрез по имени хоста с фейком чужого имени.
    Hostfakesplit,
    /// SYN клиента уходит с приклеенными данными.
    Syndata,
    /// Копия запроса с дурением; запрос проходит.
    Send,
    /// Длина датаграммы UDP меняется; заменяет оригинал.
    Udplen,
    /// За QUIC Initial первой версии уходит его копия с признаком второй.
    QuicUpgrade,
    /// Правка окна: окно и множитель во всех исходящих пакетах до первых данных.
    Wssize,
    /// Окно исходящего пустого ACK умножается после первых данных.
    WssizeCompensate,
    /// Первый ClientHello сбрасывается подставными RST.
    WssizeFirstRetry,
}

impl ActionKind {
    const ALL: [Self; 12] = [
        Self::Fake,
        Self::Multisplit,
        Self::Multidisorder,
        Self::Fakedsplit,
        Self::Hostfakesplit,
        Self::Syndata,
        Self::Send,
        Self::Udplen,
        Self::QuicUpgrade,
        Self::Wssize,
        Self::WssizeCompensate,
        Self::WssizeFirstRetry,
    ];

    /// Имена видов — как они пишутся в файле стратегии.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == name)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Fake => "fake",
            Self::Multisplit => "multisplit",
            Self::Multidisorder => "multidisorder",
            Self::Fakedsplit => "fakedsplit",
            Self::Hostfakesplit => "hostfakesplit",
            Self::Syndata => "syndata",
            Self::Send => "send",
            Self::Udplen => "udplen",
            Self::QuicUpgrade => "quic-upgrade",
            Self::Wssize => "wssize",
            Self::WssizeCompensate => "wssize-compensate",
            Self::WssizeFirstRetry => "wssize-first-retry",
        }
    }

    /// Имена всех видов — для сообщений об ошибке.
    pub fn names() -> impl Iterator<Item = &'static str> {
        Self::ALL.into_iter().map(Self::name)
    }

    /// Виды нагрузки, которые воздействие берёт без своего фильтра. Функции с
    /// стандартным аргументом `payload` в zapret2 по умолчанию берут известные;
    /// остальные — всё, что пропустил профиль.
    pub fn default_payload(self) -> PayloadFilter {
        match self {
            Self::Fake
            | Self::Multisplit
            | Self::Multidisorder
            | Self::Fakedsplit
            | Self::Hostfakesplit
            | Self::Udplen => PayloadFilter::KNOWN,
            Self::Syndata
            | Self::Send
            | Self::QuicUpgrade
            | Self::Wssize
            | Self::WssizeCompensate
            | Self::WssizeFirstRetry => PayloadFilter::ALL,
        }
    }

    /// Режим `ip_id` сгенерированных пакетов без своего `ip_id`: у `send`
    /// копия запроса сохраняет номер оригинала (`ip_id=none` в его Lua), у
    /// остальных видов — `seq`.
    pub fn default_ip_id(self) -> IpIdMode {
        match self {
            Self::Send => IpIdMode::Keep,
            _ => IpIdMode::Seq,
        }
    }

    /// Правка окна (`Youtube WS`): воздействие следит за рукопожатием и окном
    /// потока, поэтому для него перехватываются пустые пакеты и входящие SYN-ACK.
    pub fn is_window(self) -> bool {
        matches!(
            self,
            Self::Wssize | Self::WssizeCompensate | Self::WssizeFirstRetry
        )
    }

    /// Работает только с TCP.
    pub fn tcp_only(self) -> bool {
        matches!(
            self,
            Self::Multisplit
                | Self::Multidisorder
                | Self::Fakedsplit
                | Self::Hostfakesplit
                | Self::Syndata
                | Self::Wssize
                | Self::WssizeCompensate
                | Self::WssizeFirstRetry
        )
    }

    /// Работает только с UDP: `udplen` меняет датаграмму, `quic-upgrade` в Lua
    /// отступает от любого другого пакета.
    pub fn udp_only(self) -> bool {
        matches!(self, Self::Udplen | Self::QuicUpgrade)
    }

    /// Разрез: отправляет части и отбрасывает оригинал.
    pub fn is_split(self) -> bool {
        matches!(
            self,
            Self::Multisplit | Self::Multidisorder | Self::Fakedsplit | Self::Hostfakesplit
        )
    }
}

/// Стандартные аргументы воздействия — общие для всех видов zapret2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Standard {
    /// Сколько раз отправить каждый сгенерированный пакет; 0 — не отправлять.
    pub repeats: u8,
    /// Сдвиг TSval (`tcp_ts`).
    pub tcp_ts: Option<i32>,
    /// Сдвиг номера последовательности (`tcp_seq`).
    pub tcp_seq: Option<i32>,
    /// Сдвиг подтверждения (`tcp_ack`).
    pub tcp_ack: Option<i32>,
    /// Поднять опцию Timestamps (`tcp_ts_up`).
    pub tcp_ts_up: bool,
    /// Опция MD5 signature со случайной подписью (`tcp_md5`).
    pub tcp_md5: bool,
    pub ip_id: IpIdMode,
    /// Виды нагрузки, которым воздействие разрешено; умолчание — от вида
    /// воздействия ([`ActionKind::default_payload`]).
    pub payload: PayloadFilter,
    /// На каких пакетах направления запроса воздействие ещё исполняется.
    pub out_range: Range,
    /// То же для направления ответа.
    pub in_range: Range,
}

impl Default for Standard {
    fn default() -> Self {
        Self {
            repeats: 1,
            tcp_ts: None,
            tcp_seq: None,
            tcp_ack: None,
            tcp_ts_up: false,
            tcp_md5: false,
            ip_id: IpIdMode::Seq,
            payload: PayloadFilter::KNOWN,
            out_range: Range::Always,
            in_range: Range::Never,
        }
    }
}

/// Свои аргументы воздействия — зависят от вида; у каждого вида имеет смысл
/// только часть полей.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Args {
    /// `blob`: заготовки фейка (`fake` — одна или несколько; пусто — только у
    /// профиля из командной строки: фейк из запроса или умолчание).
    pub blobs: Vec<Vec<u8>>,
    /// `tls_mod`: правки заготовки по ClientHello запроса.
    pub tls_mod: TlsFakeMod,
    /// TTL фейка; `None` — как у запроса. Задаётся только командной строкой.
    pub fake_ttl: Option<u8>,
    /// Байт нагрузки во фейке-копии запроса; 0 — весь запрос. Только командной строкой.
    pub fake_len: usize,
    /// `pos`: позиции разреза в порядке задания.
    pub positions: Vec<SplitPos>,
    /// Перекрытие первой части (`seqovl`), развёрнутое шаблоном
    /// `seqovl_pattern` на всю длину; пусто — без перекрытия.
    pub overlap: Vec<u8>,
    /// `pattern`: шаблон фейков `fakedsplit`, повторяемый по кругу; пусто — нули.
    pub fakedsplit_pattern: Vec<u8>,
    /// `nofake1`–`nofake4`: какие фейки `fakedsplit` не отправлять.
    pub nofake: [bool; 4],
    /// `host`: чужое имя хоста для `hostfakesplit`; `None` — случайное.
    pub host: Option<String>,
    /// `midhost`: имя хоста режется в этом месте.
    pub midhost: Option<SplitPos>,
    /// `blob` воздействия `syndata`: данные SYN; по умолчанию 16 нулей.
    pub syndata: Vec<u8>,
    /// `udplen`: на сколько изменить длину (может быть со знаком)…
    pub increment: i32,
    /// …в пределах `min`..=`max` (0 — без границы)…
    pub min: usize,
    pub max: usize,
    /// …добивая узором `pattern`; пусто — нули.
    pub pattern: Vec<u8>,
    /// `wsize` и `scale` воздействия `wssize`; `None` — аргумент не задан, и
    /// окно (множитель) не правится.
    pub wsize: Option<u16>,
    pub scale: Option<u8>,
    /// MTU пути: от него зависит, влезет ли перекрытие в первый сегмент, когда
    /// MSS соединения неизвестен.
    pub mtu: usize,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            blobs: Vec::new(),
            tls_mod: TlsFakeMod::default(),
            fake_ttl: None,
            fake_len: 0,
            positions: Vec::new(),
            overlap: Vec::new(),
            fakedsplit_pattern: Vec::new(),
            nofake: [false; 4],
            host: None,
            midhost: None,
            syndata: vec![0; 16],
            increment: 2,
            min: 0,
            max: 0,
            pattern: Vec::new(),
            wsize: None,
            scale: None,
            mtu: 1500,
        }
    }
}

/// Одно воздействие цепочки профиля.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Action {
    pub kind: ActionKind,
    pub standard: Standard,
    pub args: Args,
}

impl Action {
    /// Воздействие вида с аргументами по умолчанию — как у функции zapret2 без
    /// аргументов.
    pub fn new(kind: ActionKind) -> Self {
        Self {
            kind,
            standard: Standard {
                payload: kind.default_payload(),
                ip_id: kind.default_ip_id(),
                ..Standard::default()
            },
            args: Args::default(),
        }
    }

    /// Проверяет аргументы; `Err` — сообщение о первой ошибке.
    pub fn validate(&self) -> Result<(), String> {
        let at = |message: String| format!("{}: {message}", self.kind.name());
        let args = &self.args;
        if usize::from(self.standard.repeats) > MAX_FAKES {
            return Err(at(format!(
                "число повторов {} больше {MAX_FAKES}",
                self.standard.repeats
            )));
        }
        if args.fake_ttl == Some(0) {
            return Err(at("TTL фейка должен быть не меньше 1".to_owned()));
        }
        if args.fake_len > MAX_FAKE_LEN {
            return Err(at(format!(
                "длина фейка {} больше {MAX_FAKE_LEN}",
                args.fake_len
            )));
        }
        if args.blobs.len() > MAX_FAKE_FILES {
            return Err(at(format!(
                "число заготовок {} больше {MAX_FAKE_FILES}",
                args.blobs.len()
            )));
        }
        for blob in &args.blobs {
            if blob.len() > MAX_FAKE_LEN {
                return Err(at(format!(
                    "заготовка длиной {} байт больше {MAX_FAKE_LEN}",
                    blob.len()
                )));
            }
        }
        if args.syndata.len() > MAX_FAKE_LEN {
            return Err(at(format!(
                "данные SYN длиной {} байт больше {MAX_FAKE_LEN}",
                args.syndata.len()
            )));
        }
        if args.positions.len() > MAX_SPLIT_POSITIONS {
            return Err(at(format!(
                "число позиций разреза {} больше {MAX_SPLIT_POSITIONS}",
                args.positions.len()
            )));
        }
        if args.fakedsplit_pattern.len() > MAX_FAKE_LEN || args.pattern.len() > MAX_FAKE_LEN {
            return Err(at(format!(
                "шаблон длиной {} байт больше {MAX_FAKE_LEN}",
                args.fakedsplit_pattern.len().max(args.pattern.len())
            )));
        }
        if args.overlap.len() > MAX_OVERLAP {
            return Err(at(format!(
                "перекрытие {} байт больше {MAX_OVERLAP}",
                args.overlap.len()
            )));
        }
        if args.overlap.len() >= args.mtu {
            return Err(at(format!(
                "перекрытие {} байт не влезает в MTU {}",
                args.overlap.len(),
                args.mtu
            )));
        }
        if !(MTU_MIN..=u16::MAX as usize).contains(&args.mtu) {
            return Err(at(format!(
                "MTU {} вне диапазона {MTU_MIN}..=65535",
                args.mtu
            )));
        }
        if let Some(host) = args.host.as_deref() {
            if host.is_empty() || host.len() > 63 || !host.is_ascii() {
                return Err(at(
                    "чужое имя хоста для hostfakesplit — от 1 до 63 знаков ASCII".to_owned(),
                ));
            }
        }
        if self.kind == ActionKind::Udplen && args.increment.unsigned_abs() as usize > MAX_FAKE_LEN
        {
            return Err(at(format!(
                "приращение длины {} больше {MAX_FAKE_LEN}",
                args.increment
            )));
        }
        if self.kind == ActionKind::Wssize
            && (args.wsize == Some(0) || args.scale.is_some_and(|scale| scale > 14))
        {
            return Err(at(
                "окно должно быть от 1, множитель окна — от 0 до 14".to_owned()
            ));
        }
        Ok(())
    }
}

/// Шаблон перекрытия длины `overlap`: `pattern`, повторяемый по кругу; пустой
/// шаблон даёт нули.
pub fn overlap_from(pattern: &[u8], overlap: usize) -> Vec<u8> {
    if pattern.is_empty() {
        return vec![0; overlap];
    }
    (0..overlap).map(|i| pattern[i % pattern.len()]).collect()
}

/// Что перехватывается фильтром в ядре: объединение портов профилей стратегии.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Capture {
    /// Порты назначения TCP.
    pub tcp: Vec<PortRange>,
    /// Порты назначения UDP.
    pub udp: Vec<PortRange>,
    /// Перехватывать SYN: так счётчик пакетов потока начинается с единицы, как в zapret.
    pub syn: bool,
    /// Перехватывать входящие RST и ответы HTTP с редиректом — для детектора.
    pub inbound: bool,
    /// Перехватывать все исходящие пакеты TCP на портах стратегии, включая
    /// пустые ACK, FIN и RST (признак `--wf-tcp-empty=1` zapret2): правки окна
    /// действуют на пустых пакетах, а предел по пакетам считает их.
    pub empty: bool,
    /// Перехватывать входящие SYN-ACK и RST на портах стратегии TCP: правкам
    /// окна нужно рукопожатие сервера — начало его нумерации, MSS и множитель
    /// окна.
    pub synack: bool,
}

impl Capture {
    /// Добавляет диапазон, если его ещё нет.
    pub fn add(ports: &mut Vec<PortRange>, range: PortRange) {
        if !ports.contains(&range) {
            ports.push(range);
        }
    }

    /// Перехватывается ли хоть что-то.
    pub fn is_empty(&self) -> bool {
        self.tcp.is_empty() && self.udp.is_empty()
    }
}

/// Настройки движка.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Число шардов; `None` — по числу логических процессоров.
    pub shards: Option<usize>,
    pub capture: Capture,
    /// Максимальный размер пачки приёма и отправки.
    pub batch: usize,
    pub queue: QueueConfig,
    /// Приоритет хендлов WinDivert: меньшие числа забирают пакет раньше.
    pub priority: i16,
    /// Логарифм числа ячеек таблицы потоков у каждого воркера.
    pub flow_bits: u8,
    /// Перехватывать и трафик локальной сети; по умолчанию он не трогается, как в zapret.
    pub lan: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            shards: None,
            capture: Capture::default(),
            batch: 32,
            queue: QueueConfig::default(),
            priority: 0,
            flow_bits: 12,
            lan: false,
        }
    }
}

impl Config {
    /// Проверяет настройки; `Err` — сообщение о первой найденной ошибке.
    pub fn validate(&self) -> Result<(), String> {
        if self.capture.is_empty() {
            return Err("не задано ни одного порта: перехватывать нечего".to_owned());
        }
        if let Some(shards) = self.shards {
            if !(1..=MAX_SHARDS).contains(&shards) {
                return Err(format!(
                    "число шардов {shards} вне диапазона 1..={MAX_SHARDS}"
                ));
            }
        }
        if !(1..=BATCH_MAX).contains(&self.batch) {
            return Err(format!(
                "размер пачки {} вне диапазона 1..={BATCH_MAX}",
                self.batch
            ));
        }
        let q = &self.queue;
        if !(QueueConfig::LENGTH_MIN..=QueueConfig::LENGTH_MAX).contains(&q.length) {
            return Err(format!("длина очереди {} вне диапазона драйвера", q.length));
        }
        if !(QueueConfig::TIME_MIN..=QueueConfig::TIME_MAX).contains(&q.time_ms) {
            return Err(format!(
                "время очереди {} мс вне диапазона драйвера",
                q.time_ms
            ));
        }
        if !(QueueConfig::SIZE_MIN..=QueueConfig::SIZE_MAX).contains(&q.size_bytes) {
            return Err(format!(
                "размер очереди {} байт вне диапазона драйвера",
                q.size_bytes
            ));
        }
        if !(8..=18).contains(&self.flow_bits) {
            return Err(format!(
                "логарифм таблицы потоков {} вне диапазона 8..=18",
                self.flow_bits
            ));
        }
        if !(-30000..=30000).contains(&self.priority) {
            return Err(format!(
                "приоритет {} вне диапазона −30000..=30000",
                self.priority
            ));
        }
        Ok(())
    }
}

/// Границы значений — из `windivert.h`; очередь занимает память только тогда,
/// когда пакеты реально копятся.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueConfig {
    /// Сколько пакетов может ждать в очереди; от 32 до 16 384.
    pub length: u32,
    /// Сколько миллисекунд пакет может ждать, прежде чем ядро его отбросит; от 100 до 16 000.
    pub time_ms: u32,
    /// Сколько байт могут занять ждущие пакеты; от 65 535 до 33 554 432.
    pub size_bytes: u32,
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            length: 16_384,
            time_ms: 2000,
            size_bytes: 33_554_432,
        }
    }
}

impl QueueConfig {
    pub const LENGTH_MIN: u32 = 32;
    pub const LENGTH_MAX: u32 = 16_384;
    pub const TIME_MIN: u32 = 100;
    pub const TIME_MAX: u32 = 16_000;
    pub const SIZE_MIN: u32 = 65_535;
    pub const SIZE_MAX: u32 = 33_554_432;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn action(kind: ActionKind) -> Action {
        Action::new(kind)
    }

    #[test]
    fn defaults_are_valid() {
        Config::default().validate().unwrap_err();
        Config {
            capture: Capture {
                tcp: vec![PortRange::single(443)],
                ..Capture::default()
            },
            ..Config::default()
        }
        .validate()
        .unwrap();
        for kind in ActionKind::ALL {
            action(kind).validate().unwrap();
            assert_eq!(ActionKind::parse(kind.name()), Some(kind));
        }
        assert_eq!(ActionKind::names().count(), ActionKind::ALL.len());
        assert_eq!(ActionKind::parse("send"), Some(ActionKind::Send));
        assert_eq!(ActionKind::parse("rst"), None);
    }

    #[test]
    fn invalid_values_are_reported() {
        let cases: Vec<Config> = vec![
            Config::default(),
            Config {
                shards: Some(65),
                ..Config::default()
            },
            Config {
                batch: 0,
                ..Config::default()
            },
            Config {
                queue: QueueConfig {
                    length: 31,
                    ..QueueConfig::default()
                },
                ..Config::default()
            },
            Config {
                queue: QueueConfig {
                    time_ms: 99,
                    ..QueueConfig::default()
                },
                ..Config::default()
            },
            Config {
                queue: QueueConfig {
                    size_bytes: 65_534,
                    ..QueueConfig::default()
                },
                ..Config::default()
            },
            Config {
                flow_bits: 19,
                ..Config::default()
            },
            Config {
                priority: 30001,
                ..Config::default()
            },
        ];
        for cfg in &cases {
            assert!(cfg.validate().is_err(), "приняты настройки {cfg:?}");
        }
    }

    /// Воздействие с правками аргументов.
    fn tuned(kind: ActionKind, tune: impl FnOnce(&mut Action)) -> Action {
        let mut action = Action::new(kind);
        tune(&mut action);
        action
    }

    #[test]
    fn boundary_values_pass() {
        Config {
            capture: Capture {
                tcp: vec![PortRange::single(443)],
                ..Capture::default()
            },
            batch: BATCH_MAX,
            shards: Some(MAX_SHARDS),
            flow_bits: 18,
            priority: -30000,
            ..Config::default()
        }
        .validate()
        .unwrap();
        tuned(ActionKind::Fake, |a| {
            a.standard.repeats = 16;
            a.args.blobs = vec![vec![0; 1500]; 8];
        })
        .validate()
        .unwrap();
        tuned(ActionKind::Multisplit, |a| {
            a.args.positions = vec![SplitPos::after(1)];
            a.args.overlap = vec![0; 1499];
        })
        .validate()
        .unwrap();
        // Позиция «после первого байта» — законна: так режет оригинал.
        tuned(ActionKind::Multisplit, |a| {
            a.args.positions = vec![SplitPos::after(1)]
        })
        .validate()
        .unwrap();
    }

    #[test]
    fn invalid_action_values_are_reported() {
        let cases = vec![
            tuned(ActionKind::Fake, |a| a.args.fake_ttl = Some(0)),
            tuned(ActionKind::Fake, |a| a.standard.repeats = 17),
            tuned(ActionKind::Fake, |a| a.args.blobs = vec![vec![0; 1501]]),
            tuned(ActionKind::Fake, |a| a.args.blobs = vec![vec![0]; 9]),
            tuned(ActionKind::Multisplit, |a| {
                a.args.positions = vec![SplitPos::after(1)];
                a.args.overlap = vec![0; 1501];
            }),
            // Перекрытие размером в MTU не влезает в первый сегмент.
            tuned(ActionKind::Multisplit, |a| {
                a.args.positions = vec![SplitPos::after(1)];
                a.args.overlap = vec![0; 1500];
            }),
            tuned(ActionKind::Multisplit, |a| {
                a.args.positions = vec![SplitPos::after(1); MAX_SPLIT_POSITIONS + 1];
            }),
            tuned(ActionKind::Syndata, |a| a.args.syndata = vec![0; 1501]),
            tuned(ActionKind::Fake, |a| a.args.fake_len = 1501),
            tuned(ActionKind::Hostfakesplit, |a| {
                a.args.host = Some(String::new())
            }),
            tuned(ActionKind::Hostfakesplit, |a| {
                a.args.host = Some("имя".to_owned())
            }),
            tuned(ActionKind::Wssize, |a| a.args.wsize = Some(0)),
            tuned(ActionKind::Wssize, |a| a.args.scale = Some(15)),
            tuned(ActionKind::Udplen, |a| a.args.increment = 1501),
        ];
        for a in &cases {
            let error = a.validate().unwrap_err();
            assert!(error.starts_with(a.kind.name()), "{error}");
        }
    }

    #[test]
    fn overlap_pattern_wraps_around() {
        // Блоб 661 байт на перекрытие 664: последние три байта — снова начало блоба.
        let pattern: Vec<u8> = (0..661u16).map(|i| i as u8).collect();
        let overlap = overlap_from(&pattern, 664);
        assert_eq!(overlap.len(), 664);
        assert_eq!(&overlap[..661], &pattern[..]);
        assert_eq!(&overlap[661..], &pattern[..3]);
        assert_eq!(overlap_from(&[], 4), vec![0; 4]);
        assert!(overlap_from(&pattern, 0).is_empty());
    }

    #[test]
    fn ports_and_limits_are_parsed() {
        assert_eq!(PortRange::parse("443"), Some(PortRange::single(443)));
        assert_eq!(
            PortRange::parse(" 1024-65535 "),
            Some(PortRange {
                first: 1024,
                last: 65535
            })
        );
        assert_eq!(PortRange::parse("20-10"), None);
        assert_eq!(PortRange::parse("70000"), None);
        assert!(
            PortRange {
                first: 1024,
                last: 65535
            }
            .contains(4430)
        );
        assert!(
            !PortRange {
                first: 1024,
                last: 65535
            }
            .contains(443)
        );
        assert_eq!(PortRange::parse("1-3").unwrap().to_string(), "1-3");
        assert_eq!(PortRange::single(80).to_string(), "80");

        assert_eq!(
            Limit::parse("n4"),
            Some(Limit {
                kind: LimitKind::Packets,
                value: 4
            })
        );
        assert_eq!(
            Limit::parse("d4"),
            Some(Limit {
                kind: LimitKind::Data,
                value: 4
            })
        );
        assert_eq!(
            Limit::parse("s100"),
            Some(Limit {
                kind: LimitKind::Sequence,
                value: 100
            })
        );
        assert_eq!(Limit::parse("4"), Limit::parse("n4"));
        assert_eq!(Limit::parse("n0"), None);
        assert_eq!(Limit::parse("x4"), None);
        assert_eq!(Limit::parse("n"), None);
    }

    #[test]
    fn ranges_are_inclusive_and_parsed_like_zapret2() {
        assert_eq!(Range::parse("a"), Some(Range::Always));
        assert_eq!(Range::parse("x"), Some(Range::Never));
        let four = Range::parse("-n4").unwrap();
        // Верхняя граница включительная: четвёртый пакет ещё под воздействием, пятый — нет.
        assert!(four.within(4, 0, 0, 0));
        assert!(!four.within(5, 0, 0, 0));
        assert!(Range::Always.within(100, 100, 0, 0));
        assert!(!Range::Never.within(0, 0, 0, 0));
        assert!(Range::parse("-s100").unwrap().within(0, 0, 100, 0));
        assert!(!Range::parse("-s100").unwrap().within(0, 0, 101, 0));
        assert!(Range::parse("-d2").unwrap().within(9, 2, 0, 0));
        // Нижнюю границу и записи без дефиса движок не понимает — это ошибка загрузки.
        for text in ["n4", "n2-", "n2-n5", "", "-n", "-a"] {
            assert!(Range::parse(text).is_none(), "{text}");
        }
        assert_eq!(four.to_string(), "-n4");
        assert_eq!(Range::Always.to_string(), "a");
        assert!(four.counts_packets());
        assert!(!Range::parse("-d2").unwrap().counts_packets());
    }

    #[test]
    fn payload_filters_intersect_like_profile_and_function() {
        use PayloadKind::*;
        let hello = PayloadFilter::parse("tls_client_hello,http_req").unwrap();
        assert!(hello.allows(TlsClientHello) && hello.allows(HttpRequest));
        assert!(!hello.allows(QuicInitial));
        assert_eq!(PayloadFilter::ALL.names().len(), 9);
        assert!(PayloadFilter::KNOWN.allows(TlsClientHello));
        assert!(!PayloadFilter::KNOWN.allows(Unknown));
        assert!(!PayloadFilter::KNOWN.allows(Empty));
        assert!(PayloadFilter::KNOWN.allows(Wireguard) && PayloadFilter::KNOWN.allows(Dht));
        // Фильтр профиля «неизвестно» и фильтр функции «все» дают «неизвестно».
        let both = PayloadFilter::parse("unknown")
            .unwrap()
            .intersect(PayloadFilter::ALL);
        assert_eq!(both.names(), ["unknown"]);
        assert_eq!(
            PayloadFilter::parse("discord_ip_discovery,stun")
                .unwrap()
                .names(),
            ["discord_ip_discovery", "stun"]
        );
        // «Все» и «известные» печатаются коротко.
        assert_eq!(PayloadFilter::ALL.to_string(), "all");
        assert_eq!(PayloadFilter::KNOWN.to_string(), "known");
        assert_eq!(hello.to_string(), "tls_client_hello,http_req");
        // Неизвестный вид — ошибка.
        assert!(PayloadFilter::parse("tls").is_none());
        assert!(PayloadFilter::parse("all,known").unwrap().is_all());
        assert!(!PayloadFilter::parse("known").unwrap().is_all());
    }

    #[test]
    fn split_positions_mix_numbers_and_markers_in_order() {
        assert_eq!(
            SplitPos::parse("midsld"),
            Some(SplitPos::at(Marker::MidSld))
        );
        assert_eq!(SplitPos::parse("host"), Some(SplitPos::at(Marker::Host)));
        assert_eq!(SplitPos::parse(" sniext+1 ").unwrap().offset, 1);
        assert_eq!(
            SplitPos::parse("endhost-2"),
            Some(SplitPos {
                marker: Some(Marker::EndHost),
                offset: -2
            })
        );
        assert_eq!(SplitPos::parse("host+0"), Some(SplitPos::at(Marker::Host)));
        // Числа — позиции от начала запроса; ноль и отрицательные не годятся.
        assert_eq!(SplitPos::parse("5"), Some(SplitPos::after(5)));
        assert_eq!(SplitPos::parse("1").unwrap().absolute(), Some(1));
        assert_eq!(SplitPos::at(Marker::Host).absolute(), None);
        // Список позиций разбирается по одной записи.
        for text in [
            "0",
            "-10",
            "nosuch+1",
            "sniext+",
            "sniext+a",
            "host+",
            "",
            "1,sld+2,midsld-1",
        ] {
            assert!(SplitPos::parse(text).is_none(), "{text}");
        }
        assert_eq!(SplitPos::at(Marker::Host).to_string(), "host");
        assert_eq!(
            SplitPos {
                marker: Some(Marker::SniExt),
                offset: 1
            }
            .to_string(),
            "sniext+1"
        );
        assert_eq!(SplitPos::after(1).to_string(), "1");
        assert_eq!(
            Marker::names().collect::<Vec<_>>(),
            [
                "method", "host", "endhost", "sld", "midsld", "endsld", "sniext"
            ]
        );
    }

    #[test]
    fn kinds_carry_their_transport_and_default_payload() {
        assert!(ActionKind::Multisplit.tcp_only());
        assert!(ActionKind::Syndata.tcp_only());
        assert!(ActionKind::Udplen.udp_only());
        assert!(ActionKind::QuicUpgrade.udp_only());
        assert!(!ActionKind::Fake.tcp_only() && !ActionKind::Fake.udp_only());
        assert!(ActionKind::Multidisorder.is_split());
        assert!(!ActionKind::Fake.is_split());
        assert_eq!(
            Action::new(ActionKind::Fake).standard.payload,
            PayloadFilter::KNOWN
        );
        assert_eq!(
            Action::new(ActionKind::Send).standard.payload,
            PayloadFilter::ALL
        );
        assert_eq!(
            Action::new(ActionKind::Syndata).standard.payload,
            PayloadFilter::ALL
        );
        assert_eq!(
            Action::new(ActionKind::Fake).standard.out_range,
            Range::Always
        );
        assert_eq!(
            Action::new(ActionKind::Fake).standard.in_range,
            Range::Never
        );
        assert_eq!(Action::new(ActionKind::Fake).standard.repeats, 1);
        assert_eq!(
            Action::new(ActionKind::Fake).args.syndata.len(),
            16,
            "данные SYN по умолчанию — 16 нулей"
        );
        assert_eq!(Action::new(ActionKind::Udplen).args.increment, 2);
        // Без своего `ip_id` копия `send` сохраняет номер оригинала, остальные — `seq`.
        assert_eq!(Action::new(ActionKind::Send).standard.ip_id, IpIdMode::Keep);
        assert_eq!(
            Action::new(ActionKind::QuicUpgrade).standard.ip_id,
            IpIdMode::Seq
        );
    }

    #[test]
    fn ip_id_modes_are_named_like_zapret2() {
        for (name, mode) in [
            ("seq", IpIdMode::Seq),
            ("zero", IpIdMode::Zero),
            ("rnd", IpIdMode::Rnd),
            ("none", IpIdMode::Keep),
        ] {
            assert_eq!(IpIdMode::parse(name), Some(mode));
            assert_eq!(mode.name(), name);
        }
        assert_eq!(IpIdMode::default(), IpIdMode::Seq);
        assert!(IpIdMode::parse("random").is_none());
    }
}
