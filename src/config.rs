//! Настройки движка: перехват, шардирование, очереди; воздействия — их параметры
//! задаются профилями стратегии, а структура общая.

use crate::desync::{IpIdMode, MAX_SPLIT_PARTS};

/// Максимальный размер пачки приёма и отправки (`WINDIVERT_BATCH_MAX`).
pub const BATCH_MAX: usize = 255;

/// Больше шардов не заводим — как в образце `passthru` из набора WinDivert.
pub const MAX_SHARDS: usize = 64;

/// Потолок повторов каждого фейка.
pub const MAX_FAKES: usize = 16;
/// Потолок числа файлов фейков на один запрос.
pub const MAX_FAKE_FILES: usize = 8;
/// Потолок длины одного фейка в байтах.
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

/// Что считается пределом в `cutoff`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CutoffKind {
    /// Число перехваченных пакетов потока в сторону сервера, с SYN включительно.
    Packets,
    /// Число пакетов с данными в сторону сервера.
    Data,
    /// Номер последовательности первого байта пакета относительно начала данных.
    Sequence,
}

/// Воздействие прекращается, когда счётчик потока достигает `value`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cutoff {
    pub kind: CutoffKind,
    pub value: u32,
}

impl Cutoff {
    /// Разбирает `n4`, `d4`, `s100`; без буквы считается `n`.
    pub fn parse(text: &str) -> Option<Self> {
        let (kind, digits) = match text.as_bytes().first()? {
            b'n' => (CutoffKind::Packets, &text[1..]),
            b'd' => (CutoffKind::Data, &text[1..]),
            b's' => (CutoffKind::Sequence, &text[1..]),
            _ => (CutoffKind::Packets, text),
        };
        let value = digits.parse().ok()?;
        (value > 0).then_some(Self { kind, value })
    }
}

/// Параметры очереди одного хендла в ядре.
///
impl std::fmt::Display for Cutoff {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match self.kind {
            CutoffKind::Packets => 'n',
            CutoffKind::Data => 'd',
            CutoffKind::Sequence => 's',
        };
        write!(f, "{kind}{}", self.value)
    }
}

/// Логическое место в запросе, от которого отсчитывается позиция разреза.
///
/// Маркеры, привязанные к имени хоста, работают только там, где движок нашёл
/// имя; `sniext` — только в TLS; в остальных протоколах остаётся один вид
/// «смещение» — это [`SplitPos::at`].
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

    /// Маркер по имени в файле стратегии — как в zapret.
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

/// Позиция разреза по маркеру со смещением: `midsld`, `sniext+1`, `endhost-2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SplitPos {
    pub marker: Marker,
    /// Смещение от маркера в байтах.
    pub offset: i32,
}

impl SplitPos {
    /// Позиция по маркеру без смещения.
    pub const fn at(marker: Marker) -> Self {
        Self { marker, offset: 0 }
    }

    /// Разбирает `midsld`, `sniext+1`, `host-2`. `None` — это не маркер
    /// (числовые позиции разбираются отдельно).
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        // Число — не маркер, даже отрицательное: от конца нагрузки zapret считает иначе.
        if text.parse::<i64>().is_ok() {
            return None;
        }
        let (name, offset) = match text.find(['+', '-']).filter(|&at| at > 0) {
            Some(at) => (&text[..at], text[at..].parse().ok()?),
            None => (text, 0),
        };
        Some(Self {
            marker: Marker::parse(name)?,
            offset,
        })
    }
}

impl std::fmt::Display for SplitPos {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.offset {
            0 => write!(f, "{}", self.marker.name()),
            offset => write!(f, "{}{offset:+}", self.marker.name()),
        }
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

/// Правки заготовки фейка TLS на каждый запрос — часть `fake-tls-mod` zapret.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TlsFakeMod {
    /// `rnd`: случайные `random` и session id в ClientHello фейка.
    pub rnd: bool,
    /// `dupsid`: session id из ClientHello запроса — если той же длины.
    pub dup_sid: bool,
}

/// Воздействие профиля: фейки перед запросом и разрез.
///
/// По умолчанию — один фейк-копия запроса с TTL 7 без разреза.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesyncConfig {
    /// Отправлять фейки.
    pub fake: bool,
    /// Разрезать запрос.
    pub split: bool,
    /// Файлы с содержимым фейков — общие для любых запросов; пусто — фейк из
    /// самого запроса. Параметрами командной строки задаётся только этот список.
    pub fake_blobs: Vec<Vec<u8>>,
    /// Фейки по виду запроса; пусто — берётся `fake_blobs`, а если и его нет —
    /// умолчание zapret для этого вида.
    pub fake_tls: Vec<Vec<u8>>,
    /// Правки последней заготовки `fake_tls` на каждый запрос; разовая правка
    /// `sni=` применяется к заготовке ещё при загрузке стратегии.
    pub tls_mod: TlsFakeMod,
    pub fake_http: Vec<Vec<u8>>,
    pub fake_unknown: Vec<Vec<u8>>,
    pub fake_quic: Vec<Vec<u8>>,
    pub fake_discord: Vec<Vec<u8>>,
    pub fake_stun: Vec<Vec<u8>>,
    pub fake_unknown_udp: Vec<Vec<u8>>,
    /// Сколько раз отправить каждый фейк; 0 — без фейков.
    pub fake_repeats: u8,
    /// TTL фейка; `None` — как у запроса.
    pub fake_ttl: Option<u8>,
    /// Сдвиг номера последовательности фейка; 0 — как у запроса.
    pub fake_seq_offset: u32,
    /// Байт нагрузки во фейке из запроса; 0 — весь запрос.
    pub fake_len: usize,
    /// Дурение по таймштампу: фейк уходит с TSval, сдвинутым на `ts_increment`,
    /// и сервер отбрасывает его как устаревший.
    pub fooling_ts: bool,
    /// Сдвиг TSval фейка.
    pub ts_increment: i32,
    /// Дурение по неверному номеру: у фейка номер последовательности сдвинут на
    /// `badseq_increment`, а подтверждение — на `badack_increment`; так фейк
    /// падает вне окна TCP и сервер его отбрасывает.
    pub fooling_badseq: bool,
    pub badseq_increment: i32,
    pub badack_increment: i32,
    /// Дурение подписью: фейк несёт TCP-опцию MD5 signature с случайной
    /// подписью; серверы на Linux такой сегмент отбрасывают.
    pub fooling_md5sig: bool,
    /// Позиции разреза нагрузки в байтах от начала; пусто — без разреза.
    pub split_positions: Vec<usize>,
    /// Позиции разреза по маркерам запроса: `midsld`, `sniext+1`. Маркер, не
    /// найденный в запросе, пропускается.
    pub split_markers: Vec<SplitPos>,
    /// Шаблон перекрытия первого сегмента, развёрнутый на всю длину
    /// перекрытия; пусто — без перекрытия.
    pub split_overlap: Vec<u8>,
    /// Режим `multidisorder`: части разреза уходят в обратном порядке.
    pub disorder: bool,
    /// Режим `fakedsplit`: части разреза перемежаются фейками из шаблона той же
    /// длины — с тем же смещением внутри шаблона.
    pub fakedsplit: bool,
    /// Шаблон фейков `fakedsplit`, повторяемый по кругу; пусто — нули.
    pub fakedsplit_pattern: Vec<u8>,
    /// Режим `syndata`: SYN клиента уходит с приклеенными данными — все ОС их
    /// игнорируют без TCP Fast Open, а DPI может принять за начало запроса.
    pub syndata: bool,
    /// Данные пакета SYN в режиме `syndata`; по умолчанию 16 нулей, как в zapret.
    pub fake_syndata: Vec<u8>,
    /// Режим `hostfakesplit`: запрос режется по имени хоста, а само имя уходит
    /// отдельным сегментом вперемешку с фейком чужого имени той же длины.
    pub hostfakesplit: bool,
    /// Чужое имя хоста для фейка `hostfakesplit`; `None` — случайное имя.
    pub hfs_host: Option<String>,
    /// Альтернативный порядок `hostfakesplit`: часть запроса за именем уходит
    /// раньше настоящего имени, так что DPI, собирающий сегменты по порядку,
    /// получает подменённый запрос целиком.
    pub hfs_altorder: bool,
    /// MTU пути; от него зависит, влезет ли перекрытие в первый сегмент.
    pub mtu: usize,
    /// Как назначать `ip_id` сгенерированным пакетам.
    pub ip_id: IpIdMode,
    /// Воздействовать и на трафик, который не удалось распознать.
    pub any_protocol: bool,
    /// Прекратить воздействие, когда счётчик потока достигнет предела.
    pub cutoff: Option<Cutoff>,
    /// Профиль ведёт автолист: подходит любому потоку на своих портах, а
    /// воздействие получает поток, чей хост есть в листе или в автолисте.
    pub autolist: bool,
}

impl Default for DesyncConfig {
    fn default() -> Self {
        Self {
            fake: true,
            split: false,
            fake_blobs: Vec::new(),
            fake_tls: Vec::new(),
            tls_mod: TlsFakeMod::default(),
            fake_http: Vec::new(),
            fake_unknown: Vec::new(),
            fake_quic: Vec::new(),
            fake_discord: Vec::new(),
            fake_stun: Vec::new(),
            fake_unknown_udp: Vec::new(),
            fake_repeats: 1,
            fake_ttl: Some(7),
            fake_seq_offset: 0,
            fake_len: 0,
            fooling_ts: false,
            ts_increment: -600_000,
            fooling_badseq: false,
            badseq_increment: -10_000,
            badack_increment: -66_000,
            fooling_md5sig: false,
            split_positions: Vec::new(),
            split_markers: Vec::new(),
            split_overlap: Vec::new(),
            disorder: false,
            fakedsplit: false,
            fakedsplit_pattern: Vec::new(),
            syndata: false,
            fake_syndata: vec![0; 16],
            hostfakesplit: false,
            hfs_host: None,
            hfs_altorder: false,
            mtu: 1500,
            ip_id: IpIdMode::Seq,
            any_protocol: false,
            cutoff: None,
            autolist: false,
        }
    }
}

impl DesyncConfig {
    /// Шаблон перекрытия длины `overlap`: `pattern`, повторяемый по кругу;
    /// пустой шаблон даёт нули.
    pub fn overlap_from(pattern: &[u8], overlap: usize) -> Vec<u8> {
        if pattern.is_empty() {
            return vec![0; overlap];
        }
        (0..overlap).map(|i| pattern[i % pattern.len()]).collect()
    }

    /// Все списки фейков профиля.
    fn blob_lists(&self) -> Vec<(&'static str, &Vec<Vec<u8>>)> {
        vec![
            ("фейки", &self.fake_blobs),
            ("фейки TLS", &self.fake_tls),
            ("фейки HTTP", &self.fake_http),
            ("фейки неизвестного протокола", &self.fake_unknown),
            ("фейки QUIC", &self.fake_quic),
            ("фейки Discord", &self.fake_discord),
            ("фейки STUN", &self.fake_stun),
            ("фейки неизвестного UDP", &self.fake_unknown_udp),
        ]
    }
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

impl DesyncConfig {
    /// Проверяет параметры воздействия; `Err` — сообщение о первой ошибке.
    pub fn validate(&self) -> Result<(), String> {
        if !self.fake && !self.split && !self.syndata {
            return Err(
                "воздействие не задано: нет ни фейков, ни разреза, ни SYN с данными".to_owned(),
            );
        }
        if self.fake_syndata.len() > MAX_FAKE_LEN {
            return Err(format!(
                "данные SYN длиной {} байт больше {MAX_FAKE_LEN}",
                self.fake_syndata.len()
            ));
        }
        if self
            .hfs_host
            .as_ref()
            .is_some_and(|host| host.is_empty() || host.len() > 63 || !host.is_ascii())
        {
            return Err("чужое имя хоста для hostfakesplit — от 1 до 63 знаков ASCII".to_owned());
        }
        if usize::from(self.fake_repeats) > MAX_FAKES {
            return Err(format!(
                "число повторов фейка {} больше {MAX_FAKES}",
                self.fake_repeats
            ));
        }
        for (what, blobs) in self.blob_lists() {
            if blobs.len() > MAX_FAKE_FILES {
                return Err(format!(
                    "число файлов фейков {} больше {MAX_FAKE_FILES} ({what})",
                    blobs.len()
                ));
            }
            if let Some(len) = blobs.iter().map(Vec::len).max() {
                if len > MAX_FAKE_LEN {
                    return Err(format!(
                        "фейк длиной {len} байт больше {MAX_FAKE_LEN} ({what})"
                    ));
                }
            }
        }
        if self.fake_len > MAX_FAKE_LEN {
            return Err(format!(
                "длина фейка {} больше {MAX_FAKE_LEN}",
                self.fake_len
            ));
        }
        if self.fake_ttl == Some(0) {
            return Err("TTL фейка должен быть не меньше 1".to_owned());
        }
        let positions = self.split_positions.len() + self.split_markers.len();
        if positions > MAX_SPLIT_POSITIONS {
            return Err(format!(
                "число позиций разреза {positions} больше {MAX_SPLIT_POSITIONS}",
            ));
        }
        if self.split_positions.contains(&0) {
            return Err("позиция разреза должна быть не меньше 1".to_owned());
        }
        if self.fakedsplit_pattern.len() > MAX_FAKE_LEN {
            return Err(format!(
                "шаблон fakedsplit длиной {} байт больше {MAX_FAKE_LEN}",
                self.fakedsplit_pattern.len()
            ));
        }
        if self.split_overlap.len() > MAX_OVERLAP {
            return Err(format!(
                "перекрытие {} байт больше {MAX_OVERLAP}",
                self.split_overlap.len()
            ));
        }
        if self.split_overlap.len() >= self.mtu {
            return Err(format!(
                "перекрытие {} байт не влезает в MTU {}",
                self.split_overlap.len(),
                self.mtu
            ));
        }
        if !(MTU_MIN..=u16::MAX as usize).contains(&self.mtu) {
            return Err(format!("MTU {} вне диапазона {MTU_MIN}..=65535", self.mtu));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        DesyncConfig::default().validate().unwrap();
    }

    #[test]
    fn invalid_values_are_reported() {
        let capture = Capture {
            tcp: vec![PortRange::single(443)],
            ..Capture::default()
        };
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
        let _ = capture;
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
        DesyncConfig {
            fake_repeats: 16,
            fake_blobs: vec![vec![0; 1500]; 8],
            split_positions: vec![1; 1],
            split_overlap: vec![0; 1499],
            ..DesyncConfig::default()
        }
        .validate()
        .unwrap();
    }

    #[test]
    fn invalid_desync_values_are_reported() {
        let cases = vec![
            DesyncConfig {
                fake_ttl: Some(0),
                ..DesyncConfig::default()
            },
            DesyncConfig {
                fake_repeats: 17,
                ..DesyncConfig::default()
            },
            DesyncConfig {
                fake_blobs: vec![vec![0; 1501]],
                ..DesyncConfig::default()
            },
            DesyncConfig {
                fake_quic: vec![vec![0]; 9],
                ..DesyncConfig::default()
            },
            DesyncConfig {
                split_positions: vec![0],
                split: true,
                ..DesyncConfig::default()
            },
            DesyncConfig {
                split_overlap: vec![0; 1501],
                ..DesyncConfig::default()
            },
            DesyncConfig {
                fake: false,
                ..DesyncConfig::default()
            },
        ];
        for cfg in &cases {
            assert!(cfg.validate().is_err(), "приняты настройки {cfg:?}");
        }
    }

    #[test]
    fn overlap_pattern_wraps_around() {
        // Блоб 661 байт на перекрытие 664: последние три байта — снова начало блоба.
        let pattern: Vec<u8> = (0..661u16).map(|i| i as u8).collect();
        let overlap = DesyncConfig::overlap_from(&pattern, 664);
        assert_eq!(overlap.len(), 664);
        assert_eq!(&overlap[..661], &pattern[..]);
        assert_eq!(&overlap[661..], &pattern[..3]);
        assert_eq!(DesyncConfig::overlap_from(&[], 4), vec![0; 4]);
        assert!(DesyncConfig::overlap_from(&pattern, 0).is_empty());
    }

    #[test]
    fn ports_and_cutoff_are_parsed() {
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
            Cutoff::parse("n4"),
            Some(Cutoff {
                kind: CutoffKind::Packets,
                value: 4
            })
        );
        assert_eq!(
            Cutoff::parse("d4"),
            Some(Cutoff {
                kind: CutoffKind::Data,
                value: 4
            })
        );
        assert_eq!(
            Cutoff::parse("s100"),
            Some(Cutoff {
                kind: CutoffKind::Sequence,
                value: 100
            })
        );
        assert_eq!(
            Cutoff::parse("4"),
            Some(Cutoff {
                kind: CutoffKind::Packets,
                value: 4
            })
        );
        assert_eq!(Cutoff::parse("n0"), None);
        assert_eq!(Cutoff::parse("x4"), None);
        assert_eq!(Cutoff::parse("n"), None);
    }

    #[test]
    fn split_positions_carry_markers_with_offsets() {
        assert_eq!(
            SplitPos::parse("midsld"),
            Some(SplitPos::at(Marker::MidSld))
        );
        assert_eq!(SplitPos::parse("host"), Some(SplitPos::at(Marker::Host)));
        assert_eq!(SplitPos::parse(" sniext+1 ").unwrap().offset, 1);
        assert_eq!(SplitPos::parse("endhost-2").unwrap().offset, -2);
        assert_eq!(SplitPos::parse("host+0"), Some(SplitPos::at(Marker::Host)));
        // Числа, отрицательные числа и неизвестные имена — не маркеры.
        for text in ["5", "-10", "nosuch+1", "sniext+", "sniext+a", "host+"] {
            assert!(SplitPos::parse(text).is_none(), "{text}");
        }
        assert_eq!(SplitPos::at(Marker::Host).to_string(), "host");
        assert_eq!(
            SplitPos {
                marker: Marker::SniExt,
                offset: 1
            }
            .to_string(),
            "sniext+1"
        );
        assert_eq!(
            Marker::names().collect::<Vec<_>>(),
            [
                "method", "host", "endhost", "sld", "midsld", "endsld", "sniext"
            ]
        );
    }
}
