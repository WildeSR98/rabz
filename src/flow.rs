//! Таблица потоков воркера: состояние соединения от пакета к пакету.
//!
//! Оба направления потока попадают в один шард — фильтр в ядре делит трафик по
//! адресу удалённой стороны, — поэтому таблица принадлежит одному воркеру и не
//! требует синхронизации. Таблица фиксированного размера: ячейка выбирается
//! хешем ключа, а внутри группы из четырёх ячеек вытесняется самая давно не
//! тронутая. Аллокаций в цикле нет — кроме сборки запроса из частей.

use std::hash::Hasher;
use std::net::IpAddr;

use crate::fx::FxHasher;

/// Самое длинное имя хоста, которое хранится в потоке; более длинные имена
/// в потоке не запоминаются — для детектора такой поток не существует.
pub const HOST_MAX: usize = 64;

/// Длина адреса пакета WinDivert в байтах.
pub const ADDR_LEN: usize = 80;

/// Ячеек в одной группе вытеснения.
const WAYS: usize = 4;

/// Задержанный пакет: байты и адрес WinDivert.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    pub bytes: Vec<u8>,
    pub addr: [u8; ADDR_LEN],
}

/// Пакеты потока, задержанные ради сборки запроса из частей.
#[derive(Debug, Default)]
pub struct Hold {
    pub packets: Vec<Held>,
    /// Срок в миллисекундах внутренних часов, до которого ждём продолжения.
    pub deadline_ms: u64,
}

/// Прикладной протокол: потока TCP (по первому сегменту с данными) или
/// отдельной датаграммы UDP.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum L7 {
    /// Пока не опознан: либо данных не было, либо это не HTTP и не TLS.
    #[default]
    Unknown,
    Http,
    Tls,
    Quic,
    Discord,
    Stun,
    /// Известные протоколы, которые движок не трогает.
    Wireguard,
    Dht,
}

/// Ключ потока: протокол и четвёрка «адрес:порт». Стороной клиента считается
/// та, что отправила первый перехваченный пакет.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub proto: u8,
    pub client: IpAddr,
    pub server: IpAddr,
    pub client_port: u16,
    pub server_port: u16,
}

impl FlowKey {
    /// Ключ по пакету; `client_is_source` — пакет идёт от клиента к серверу.
    pub fn new(pkt: &crate::packet::Packet<'_>, client_is_source: bool) -> Self {
        let (client, server) = if client_is_source {
            (pkt.src, pkt.dst)
        } else {
            (pkt.dst, pkt.src)
        };
        let ports = |at: usize| u16::from_be_bytes([pkt.buf[at], pkt.buf[at + 1]]);
        let source_port = ports(pkt.transport);
        let dest_port = ports(pkt.transport + 2);
        let (client_port, server_port) = if client_is_source {
            (source_port, dest_port)
        } else {
            (dest_port, source_port)
        };
        Self {
            proto: match pkt.l4 {
                crate::packet::L4::Tcp(_) => crate::packet::PROTO_TCP,
                crate::packet::L4::Udp => crate::packet::PROTO_UDP,
                _ => 0,
            },
            client,
            server,
            client_port,
            server_port,
        }
    }

    fn hash(&self) -> u64 {
        let mut hasher = FxHasher::default();
        hasher.write_u8(self.proto);
        hasher.write(&self.client_port.to_ne_bytes());
        hasher.write(&self.server_port.to_ne_bytes());
        match (self.client, self.server) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                hasher.write(&a.octets());
                hasher.write(&b.octets());
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                hasher.write(&a.octets());
                hasher.write(&b.octets());
            }
            // Адреса разных семейств в одном потоке не встречаются.
            _ => {}
        }
        hasher.finish()
    }
}

/// Счёт потока для детектора.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Verdict {
    /// Признаков ни неудачи, ни успеха ещё не было.
    #[default]
    Open,
    Failed,
    Success,
}

/// Сборка запроса из частей.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reassembly {
    /// Сборка идёт: первые части уже задержаны.
    pub active: bool,
    /// Номер последовательности, с которого ждём следующий сегмент TCP.
    pub expect_seq: u32,
    /// Сколько байт уже собрано.
    pub got: usize,
    /// Сколько байт нужно.
    pub need: usize,
    /// Счётчики потока на момент задержки первой части: по ним проверяется
    /// предел `cutoff` для первой части, а не для последней.
    pub packets_at_start: u32,
    pub data_at_start: u32,
    /// Номер последовательности первой части — для предела `cutoff` по последовательности.
    pub seq_at_start: u32,
}

/// Рукопожатие сервера — из входящего SYN-ACK.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Peer {
    /// Начальный номер последовательности сервера.
    pub seq0: u32,
    /// MSS, названный сервером; `None` — SYN-ACK не виден.
    pub mss: Option<u16>,
}

/// Состояние правок окна (`Youtube WS`) — по воздействиям `wssize*`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Window {
    /// `wssize-first-retry`: SYN потока этим воздействием уже виден, сброс не
    /// удался или повторный ClientHello пришёл позже двух секунд — воздействие
    /// отсечено в обе стороны.
    pub retry_cut: bool,
    /// Когда отправлены подставные RST (секунды внутренних часов). Повторный
    /// ClientHello в течение двух секунд отбрасывается; позже — отсекает
    /// воздействие.
    pub reset_at: Option<u32>,
    /// `wssize-compensate`: SYN клиента с множителем окна больше единицы. С ним
    /// запоминаются начальный номер последовательности клиента и множитель.
    pub syn_seq: u32,
    pub multiplier: Option<u16>,
    /// Сервер тоже масштабирует окно (SYN-ACK с опцией Window Scale).
    pub scaling: bool,
    /// Первый пакет с данными прошёл — окно следующих пакетов умножается.
    pub past_cutoff: bool,
    /// `wssize`: отсечён после первого пакета с данными.
    pub wssize_cut: bool,
}

/// Состояние одного потока.
#[derive(Debug)]
pub struct Flow {
    pub key: Option<FlowKey>,
    /// Когда поток последний раз видел пакет.
    pub last_ms: u64,
    pub l7: L7,
    /// Опознан ли протокол (первый сегмент TCP уже классифицирован).
    pub classified: bool,
    pub host_known: bool,
    /// Имя хоста взято из кэша адресов; имя из запроса потока заменяет его.
    pub host_cached: bool,
    pub host_len: u8,
    pub host: [u8; HOST_MAX],
    /// Привязанный профиль или «профиль не найден»; `None` — поиск ещё не шёл.
    pub profile: Option<Option<u16>>,
    /// Счётчики для `cutoff`.
    pub packets: u32,
    pub data: u32,
    /// Начальный номер последовательности: относительный номер первого байта данных — 1.
    pub seq0: u32,
    /// MSS из SYN клиента — предел нагрузки сегмента; `None`, если SYN не виделся.
    pub mss: Option<u16>,
    /// Рукопожатие сервера — SYN-ACK; `None`, если он не перехватывался.
    pub peer: Option<Peer>,
    pub window: Window,
    /// Первый запрос потока: диапазон номеров последовательности.
    pub req_seq: u32,
    pub req_end: u32,
    /// Сколько байт запроса уже принято, считая от `req_seq`.
    pub req_seen: u32,
    pub have_req: bool,
    /// Повторы первого запроса (TCP) или число пакетов Initial (UDP).
    pub repeats: u32,
    /// Поток наблюдается детектором.
    pub watch: bool,
    pub verdict: Verdict,
    /// Сборка для этого потока уже не удалась — больше не пытаемся.
    pub gave_up: bool,
    pub reasm: Reassembly,
    pub hold: Option<Box<Hold>>,
    /// Собранные из частей байты запроса.
    pub assembled: Vec<u8>,
    /// Покрытые интервалы сборки (смещение, длина) — для QUIC, где части идут со смещениями.
    pub ranges: Vec<(u32, u32)>,
}

impl Default for Flow {
    fn default() -> Self {
        Self {
            key: None,
            last_ms: 0,
            l7: L7::Unknown,
            classified: false,
            host_known: false,
            host_cached: false,
            host_len: 0,
            host: [0; HOST_MAX],
            profile: None,
            packets: 0,
            data: 0,
            seq0: 0,
            mss: None,
            peer: None,
            window: Window::default(),
            req_seq: 0,
            req_end: 0,
            req_seen: 0,
            have_req: false,
            repeats: 0,
            watch: false,
            verdict: Verdict::Open,
            gave_up: false,
            reasm: Reassembly::default(),
            hold: None,
            assembled: Vec::new(),
            ranges: Vec::new(),
        }
    }
}

impl Flow {
    /// Имя хоста потока, если оно известно.
    pub fn host(&self) -> Option<&[u8]> {
        (self.host_known && self.host_len > 0).then(|| &self.host[..usize::from(self.host_len)])
    }

    /// Запоминает имя хоста; слишком длинное считается неизвестным.
    pub fn set_host(&mut self, host: Option<&[u8]>) {
        self.host_known = true;
        self.host_len = 0;
        if let Some(host) = host.filter(|host| host.len() <= HOST_MAX) {
            self.host[..host.len()].copy_from_slice(host);
            self.host_len = host.len() as u8;
        }
    }

    /// Привязанный профиль, если он есть.
    pub fn profile_index(&self) -> Option<u16> {
        self.profile.flatten()
    }

    /// Предел нагрузки сегмента: меньший из MSS клиента и сервера — что примет
    /// принимающая сторону. `None` — MSS не известен.
    pub fn segment_mss(&self) -> Option<u16> {
        let server = self.peer.and_then(|peer| peer.mss);
        match (self.mss, server) {
            (Some(client), Some(server)) => Some(client.min(server)),
            (client, server) => client.or(server),
        }
    }
}

/// Таблица потоков: группы по [`WAYS`] ячеек, группа выбирается хешем ключа.
pub struct FlowTable {
    slots: Box<[Flow]>,
    mask: u32,
}

impl FlowTable {
    /// Таблица на `2^bits` групп.
    pub fn new(bits: u8) -> Self {
        let sets = 1usize << bits;
        Self {
            slots: (0..sets * WAYS).map(|_| Flow::default()).collect(),
            mask: (sets - 1) as u32,
        }
    }

    /// Поток по ключу, если он есть в таблице.
    pub fn get(&self, key: &FlowKey) -> Option<&Flow> {
        let first = (key.hash() as u32 & self.mask) as usize * WAYS;
        self.slots[first..first + WAYS]
            .iter()
            .find(|flow| flow.key == Some(*key))
    }

    /// Поток по ключю для изменения.
    pub fn get_mut(&mut self, key: &FlowKey) -> Option<&mut Flow> {
        let first = (key.hash() as u32 & self.mask) as usize * WAYS;
        self.slots[first..first + WAYS]
            .iter_mut()
            .find(|flow| flow.key == Some(*key))
    }

    /// Поток по ключу; отсутствующий создаётся. Второй элемент — задержка
    /// вытесненного потока, если она была: вызывающий обязан её отправить.
    pub fn get_or_insert(&mut self, key: FlowKey, now_ms: u64) -> (&mut Flow, Option<Box<Hold>>) {
        let first = (key.hash() as u32 & self.mask) as usize * WAYS;
        let group = &mut self.slots[first..first + WAYS];
        if let Some(position) = group.iter().position(|flow| flow.key == Some(key)) {
            let flow = &mut group[position];
            flow.last_ms = now_ms;
            return (flow, None);
        }
        let position = match group.iter().position(|flow| flow.key.is_none()) {
            Some(position) => position,
            None => {
                // Вытесняем самый давно не тронутый.
                let mut oldest = 0;
                for candidate in 1..WAYS {
                    if group[candidate].last_ms < group[oldest].last_ms {
                        oldest = candidate;
                    }
                }
                oldest
            }
        };
        let flow = &mut group[position];
        let evicted = flow.hold.take();
        *flow = Flow {
            key: Some(key),
            last_ms: now_ms,
            ..Flow::default()
        };
        (flow, evicted)
    }

    /// Все задержки, у которых истёк срок; потоки их теряют.
    pub fn expire(&mut self, now_ms: u64) -> impl Iterator<Item = Box<Hold>> + '_ {
        self.slots.iter_mut().filter_map(move |flow| {
            let due = flow
                .hold
                .as_ref()
                .is_some_and(|hold| hold.deadline_ms <= now_ms);
            if !due {
                return None;
            }
            flow.reasm.active = false;
            flow.hold.take()
        })
    }

    /// Ближайший срок среди задержек, если они есть.
    pub fn next_deadline(&self) -> Option<u64> {
        self.slots
            .iter()
            .filter_map(|flow| flow.hold.as_ref().map(|hold| hold.deadline_ms))
            .min()
    }

    /// Число потоков в таблице.
    pub fn len(&self) -> usize {
        self.slots.iter().filter(|flow| flow.key.is_some()).count()
    }

    pub fn is_empty(&self) -> bool {
        self.slots.iter().all(|flow| flow.key.is_none())
    }
}
