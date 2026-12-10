//! Решение по пакету: найти поток, узнать вид нагрузки, подобрать профиль и
//! решить, какие воздействия профиля исполнить; заодно сообщить детектору о
//! неудачах и успехах.
//!
//! Отбор профиля повторяет zapret2: профили проверяются по порядку, берётся
//! первый подошедший. Поток помнит привязанный профиль; поиск идёт заново,
//! только когда в потоке впервые становится известно имя хоста.
//!
//! Крупный запрос — ClientHello браузера около 1,8 КБ — приходит частями: по
//! сегментам TCP или по пакетам QUIC, причем имя хоста лежит в конце. Чтобы его
//! прочитать, первые части задерживаются в потоке, а когда запрос собран,
//! цепочка воздействий исполняется один раз по всему блоку; остальные
//! задержанные сегменты отбрасываются, если сработал разрез, иначе уходят как
//! есть. Не дождавшись продолжения, задержанное отпускают как есть.
//!
//! Правки окна (`Youtube WS`) ведут поток от SYN до первых данных. Имя хоста
//! для SYN берётся из кэша «адрес → имя» — его назвал раньше другой поток к тому
//! же адресу, — поэтому профиль известен ещё до запроса. Первое соединение к
//! адресу сбрасывается: `wssize-first-retry` шлёт подставные RST в обе стороны
//! и отбрасывает ClientHello. Повторные идут с окном и множителем клиента,
//! переписанными `wssize`, а окно пустых ACK после первых данных умножает
//! `wssize-compensate`.

use std::net::IpAddr;
use std::sync::Arc;

use crate::config::{Action, ActionKind, Args, PayloadKind};
use crate::desync;
use crate::detect::FailSeries;
use crate::flow::{
    ADDR_LEN, Flow, FlowKey, FlowTable, HOST_MAX, Held, Hold, L7, Peer, Reassembly, Verdict, Window,
};
use crate::ipcache::IpCache;
use crate::lists::AutoList;
use crate::packet::{L4, Packet, Tcp, http, l7, quic, tls};
use crate::strategy::{DetectorConfig, IPCACHE_LIFETIME, Profile, Proto, Strategy};

/// Сколько миллисекунд ждать продолжения задержанного запроса.
pub const HOLD_MS: u64 = 150;
/// Больше байт запроса не собираем — как лимит сборки в zapret.
pub const ASSEMBLY_MAX: usize = 16_384;
/// Больше пакетов одного потока не задерживаем.
const HOLD_PACKETS_MAX: usize = 8;

const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_ACK: u8 = 0x10;
const TCP_FIN: u8 = 0x01;

/// Подставных сбросов на адрес назначения и порт за окно бюджета — как в zapret2.
const RESET_LIMIT: u8 = 8;
/// Окно бюджета подставных сбросов, секунд.
const RESET_PERIOD_S: u32 = 10;
/// Адресов с бюджетом подставных сбросов.
const RESET_DESTINATIONS: usize = 256;
/// Столько секунд повторный ClientHello после сброса отбрасывается; позже
/// воздействие отсекается.
const RETRY_GRACE_S: u32 = 2;

/// Что сделать с пакетом.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Decision {
    /// Вернуть в ядро как есть.
    #[default]
    Pass,
    /// Оставить в потоке: задержан ради сборки запроса из частей.
    Hold,
    /// Исполнить цепочку воздействий профиля. `active` — bitmask воздействий,
    /// которым этот пакет разрешён по виду нагрузки и пределу (бит с номером
    /// воздействия в цепочке); `mss` — предел сегмента, названный в SYN потока.
    Chain {
        profile: usize,
        kind: PayloadKind,
        udp: bool,
        mss: Option<u16>,
        active: u64,
        window: WindowEdit,
    },
    /// Запрос собран из сегментов: цепочка исполняется один раз по всему
    /// блоку `request` с заголовками первого сегмента; `rest` — остальные
    /// задержанные сегменты.
    Assembled {
        profile: usize,
        kind: PayloadKind,
        udp: bool,
        mss: Option<u16>,
        active: u64,
        request: Vec<u8>,
        rest: Vec<Held>,
        window: WindowEdit,
    },
}

/// Правка окна пакета (`Youtube WS`) — то, что решающий вывел из состояния
/// потока.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WindowEdit {
    /// Окно, с которым уходят и сам пакет, и каждый пакет серии по нему.
    pub window: Option<u16>,
    /// Новый множитель в опции Window Scale самого пакета.
    pub scale: Option<u8>,
    /// Первый ClientHello сбрасывается подставными RST (`wssize-first-retry`):
    /// пакет не отправляется, остальные воздействия на нём отменяются.
    pub reset: bool,
}

/// Событие для журнала.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Детектор внёс имя хоста в автолист.
    AutolistAdded(String),
    /// Имя хоста внесено в автолист в памяти, но не записалось в файл.
    AutolistError(String),
}

/// Итог обработки одного пакета.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Step {
    /// Пакеты, задержанные раньше: отправить до текущего, каждый со своим решением.
    pub release: Vec<(Held, Decision)>,
    /// Решение по текущему пакету.
    pub action: Decision,
    pub event: Option<Event>,
    /// Запрос только что собрали из частей.
    pub assembled: bool,
    /// Детектор отметил неудачу потока (серия могла ещё не завершиться).
    pub failed: bool,
}

/// Бюджет подставных сбросов одного адреса назначения и порта.
struct ResetBudget {
    server: IpAddr,
    port: u16,
    /// Начало окна бюджета, секунды внутренних часов.
    start_s: u32,
    count: u8,
}

/// Решает по пакетам одного воркера; таблица потоков передаётся снаружи.
pub struct Decider<'a> {
    strategy: Arc<Strategy>,
    autolist: Option<&'a AutoList>,
    detector: DetectorConfig,
    series: FailSeries,
    now_ms: u64,
    /// Сколько потоков держат задержанные пакеты.
    holds: u32,
    /// Буфер расшифрованного пакета QUIC и буфер его кадров CRYPTO.
    clean: [u8; quic::BUFFER_LEN],
    crypto: [u8; quic::BUFFER_LEN],
    /// В стратегии есть правки окна (`Youtube WS`).
    window: bool,
    /// Кэш «адрес → имя» (`--ipcache-hostname` zapret2); ведётся только с
    /// правками окна — им имя хоста нужно на SYN.
    ipcache: Option<IpCache>,
    /// Бюджеты подставных сбросов по адресам назначения.
    resets: Vec<ResetBudget>,
}

impl<'a> Decider<'a> {
    pub fn new(strategy: Arc<Strategy>, autolist: Option<&'a AutoList>) -> Self {
        let window = strategy.has_window();
        let detector = strategy.detector;
        let ipcache_lifetime = strategy.ipcache_lifetime;
        Self {
            strategy,
            autolist,
            detector,
            series: FailSeries::new(10, detector),
            now_ms: 0,
            holds: 0,
            clean: [0; quic::BUFFER_LEN],
            crypto: [0; quic::BUFFER_LEN],
            window,
            ipcache: window.then(|| IpCache::new(ipcache_lifetime.unwrap_or(IPCACHE_LIFETIME))),
            resets: Vec::with_capacity(RESET_DESTINATIONS),
        }
    }

    /// Берёт новую версию стратегии — ту же с перечитанными листами. Номера
    /// профилей не меняются, поэтому поток, уже выбравший профиль, доживает с ним.
    pub fn swap(&mut self, strategy: Arc<Strategy>) {
        self.strategy = strategy;
    }

    /// Обрабатывает исходящий или входящий пакет потока.
    pub fn handle(
        &mut self,
        flows: &mut FlowTable,
        pkt: &Packet<'_>,
        addr: [u8; ADDR_LEN],
        outbound: bool,
        impostor: bool,
        now_ms: u64,
    ) -> Step {
        let mut step = Step::default();
        // Чужой фейк не трогаем: иначе цепочка подделок может замкнуться.
        if impostor {
            return step;
        }
        self.now_ms = now_ms;
        let key = FlowKey::new(pkt, outbound);
        if !outbound {
            if let Some(flow) = flows.get_mut(&key) {
                self.inbound(flow, pkt, &mut step);
            }
            return step;
        }
        // Новый поток: имя хоста мог назвать раньше другой поток к тому же адресу.
        let fresh = flows.get(&key).is_none();
        let (flow, evicted) = flows.get_or_insert(key, now_ms);
        if let Some(hold) = evicted {
            self.holds = self.holds.saturating_sub(1);
            step.release.extend(release_all(*hold));
        }
        if fresh {
            let cached = self
                .ipcache
                .as_ref()
                .and_then(|cache| cache.get(key.server, now_ms));
            if let Some(name) = cached {
                flow.set_host(Some(name));
                flow.host_cached = true;
            }
        }
        match pkt.l4 {
            L4::Tcp(tcp) => {
                // SYN отмечает начало нумерации и сам получает цепочку профиля:
                // правки окна и SYN с данными (`syndata`) исполняются на нём.
                if tcp.flags & TCP_SYN != 0 {
                    flow.seq0 = tcp.seq;
                    flow.mss = desync::tcp_mss(pkt);
                    flow.packets = flow.packets.wrapping_add(1);
                    // SYN с данными или с опцией TCP Fast Open не трогается: их
                    // изменение ломает соединение.
                    if !pkt.payload().is_empty() || desync::has_fastopen(pkt) {
                        return step;
                    }
                    step.action = self.decide(
                        flow,
                        pkt,
                        Proto::Tcp,
                        PayloadKind::Empty,
                        None,
                        flow.packets,
                        0,
                        tcp.seq,
                    );
                    return step;
                }
                // Пустой пакет — только с правками окна: тогда оригинал перехватывает
                // его (`--wf-tcp-empty=1`), считает пакетом потока и проводит через
                // цепочку. Без правок окна пустые ACK не перехватываются.
                if pkt.payload().is_empty() {
                    if self.window {
                        flow.packets = flow.packets.wrapping_add(1);
                        step.action = self.decide(
                            flow,
                            pkt,
                            Proto::Tcp,
                            PayloadKind::Empty,
                            None,
                            flow.packets,
                            0,
                            tcp.seq,
                        );
                    }
                    return step;
                }
                count_data(flow, tcp.seq);
                self.tcp(flow, pkt, tcp, addr, &mut step);
            }
            L4::Udp => {
                flow.packets = flow.packets.wrapping_add(1);
                flow.data = flow.data.wrapping_add(1);
                self.udp(flow, pkt, addr, &mut step);
            }
            L4::Other => {}
        }
        step
    }

    /// Число потоков, задержавших пакеты ради сборки.
    pub fn holds(&self) -> u32 {
        self.holds
    }

    /// Отпускает задержанные пакеты, у которых истёк срок.
    pub fn expire(&mut self, flows: &mut FlowTable, now_ms: u64) -> Vec<(Held, Decision)> {
        flows
            .expire(now_ms)
            .inspect(|_| self.holds = self.holds.saturating_sub(1))
            .flat_map(|hold| hold.packets.into_iter().map(|held| (held, Decision::Pass)))
            .collect()
    }

    // --- TCP -------------------------------------------------------------------

    fn tcp(
        &mut self,
        flow: &mut Flow,
        pkt: &Packet<'_>,
        tcp: Tcp,
        addr: [u8; ADDR_LEN],
        step: &mut Step,
    ) {
        let payload = pkt.payload();
        let record = tls::record_need(payload);
        self.track_request(flow, tcp.seq, payload.len(), record, step);

        // Сборка запроса из сегментов уже идёт.
        if flow.reasm.active {
            if tcp.seq == flow.reasm.expect_seq {
                let take = payload.len().min(flow.reasm.need - flow.reasm.got);
                flow.assembled.extend_from_slice(&payload[..take]);
                flow.reasm.got += take;
                flow.reasm.expect_seq = tcp.seq.wrapping_add(payload.len() as u32);
                let complete = flow.reasm.got >= flow.reasm.need;
                self.hold(flow, pkt.buf, addr, complete, step);
                return;
            }
            // Пришёл не тот сегмент: сборка не удалась, задержанное уходит как есть.
            self.abort(flow, step);
        }

        if !flow.classified {
            flow.classified = true;
            flow.l7 = l7::classify_tcp(payload);
        }
        // Первый сегмент крупного ClientHello: задерживаем до прихода остальных.
        if flow.l7 == L7::Tls && !flow.gave_up {
            if let Some(need) = record.filter(|&need| need <= ASSEMBLY_MAX) {
                flow.reasm = Reassembly {
                    active: true,
                    expect_seq: tcp.seq.wrapping_add(payload.len() as u32),
                    got: payload.len(),
                    need,
                    packets_at_start: flow.packets,
                    data_at_start: flow.data,
                    seq_at_start: tcp.seq,
                };
                flow.assembled.clear();
                flow.assembled.extend_from_slice(payload);
                self.hold(flow, pkt.buf, addr, false, step);
                return;
            }
        }
        // Вид нагрузки — по сигнатуре в начале сегмента: у соединения TLS только
        // сегмент с началом ClientHello — `tls_client_hello`, у HTTP каждый
        // сегмент — `http_req`, остальные — «неизвестно».
        let kind = tcp_payload_kind(flow.l7, payload);
        let request = match kind {
            PayloadKind::TlsClientHello => tls::client_hello_sni(payload),
            PayloadKind::HttpRequest => http::request_host(payload),
            _ => None,
        };
        step.action = self.decide(
            flow,
            pkt,
            Proto::Tcp,
            kind,
            request,
            flow.packets,
            flow.data,
            tcp.seq,
        );
    }

    /// Следит за первым запросом потока: повторами его байтов и данными за его
    /// пределами — это признаки неудачи и успеха для детектора.
    fn track_request(
        &mut self,
        flow: &mut Flow,
        seq: u32,
        len: usize,
        record: Option<usize>,
        step: &mut Step,
    ) {
        if !flow.have_req {
            flow.have_req = true;
            flow.req_seq = seq;
            // Запрос длится до конца записи TLS, если она известна, иначе — первый сегмент.
            flow.req_end = seq
                .wrapping_add(len as u32)
                .wrapping_add(record.map_or(0, |need| (need - len) as u32));
            flow.req_seen = len as u32;
            return;
        }
        let offset = seq.wrapping_sub(flow.req_seq) as u64;
        let request = flow.req_end.wrapping_sub(flow.req_seq) as u64;
        if offset >= ASSEMBLY_MAX as u64 {
            return;
        }
        if offset < u64::from(flow.req_seen) {
            // Уже виденные байты: повтор запроса — сервер не отвечает.
            flow.repeats = flow.repeats.saturating_add(1);
            if flow.repeats >= u32::from(self.detector.retrans_threshold) {
                self.fail(flow, step);
            }
        } else if offset + len as u64 <= request {
            // Очередная часть того же запроса.
            flow.req_seen = (offset + len as u64) as u32;
        } else {
            // Клиент шлёт новое: рукопожатие прошло.
            self.succeed(flow);
        }
    }

    // --- UDP -------------------------------------------------------------------

    fn udp(&mut self, flow: &mut Flow, pkt: &Packet<'_>, addr: [u8; ADDR_LEN], step: &mut Step) {
        let datagram = pkt.payload();
        let l7 = l7::classify_udp(datagram);
        flow.l7 = l7;
        // Детектор: повторные Initial без ответа; любой другой пакет — ответ получен.
        if !flow.have_req {
            flow.have_req = true;
        } else if l7 == L7::Quic {
            flow.repeats = flow.repeats.saturating_add(1);
            if flow.repeats >= u32::from(self.detector.retrans_threshold) {
                self.fail(flow, step);
            }
        } else {
            self.succeed(flow);
        }
        // Вид нагрузки Initial получает каждый пакет Initial — читается он или
        // нет; пустая датаграмма — «пусто».
        let kind = if datagram.is_empty() {
            PayloadKind::Empty
        } else {
            PayloadKind::from_l7(l7)
        };
        let plain = |this: &mut Self, flow: &mut Flow, pkt: &Packet<'_>| {
            this.decide(
                flow,
                pkt,
                Proto::Udp,
                kind,
                None,
                flow.packets,
                flow.data,
                0,
            )
        };
        if l7 != L7::Quic {
            step.action = plain(self, flow, pkt);
            return;
        }
        let Some(len) = quic::decrypt_initial(datagram, &mut self.clean) else {
            // Не расшифрован: клиент защитил пакет неподдержёным шифром.
            step.action = plain(self, flow, pkt);
            return;
        };
        let Some(pieces) = quic::crypto_pieces(&self.clean[..len], &mut self.crypto) else {
            step.action = plain(self, flow, pkt);
            return;
        };
        if flow.reasm.active {
            // Очередная часть: раскладываем её кадры по смещениям.
            if pieces.high > flow.assembled.len() {
                flow.assembled.resize(pieces.high, 0);
            }
            for &(offset, len) in &pieces.ranges[..pieces.count] {
                let (from, to) = (offset as usize, (offset + len) as usize);
                flow.assembled[from..to].copy_from_slice(&self.crypto[from..to]);
            }
            flow.ranges
                .extend_from_slice(&pieces.ranges[..pieces.count]);
            let complete = quic::coverage(&flow.ranges) >= flow.reasm.need;
            self.hold(flow, pkt.buf, addr, complete, step);
            return;
        }

        // Рукопожатие должно начинаться сообщением ClientHello с нулевого смещения.
        let need = 4
            + (usize::from(self.crypto[1]) << 16
                | usize::from(self.crypto[2]) << 8
                | usize::from(self.crypto[3]));
        if !(self.crypto[0] == 0x01 && pieces.ranges[0].0 == 0 && need <= quic::BUFFER_LEN) {
            step.action = plain(self, flow, pkt);
            return;
        }

        if quic::coverage(&pieces.ranges[..pieces.count]) >= need {
            // ClientHello целиком в одном пакете.
            let host = tls::handshake_sni(&self.crypto[..need]).map(|host| host.to_vec());
            step.action = self.decide(
                flow,
                pkt,
                Proto::Udp,
                kind,
                host.as_deref(),
                flow.packets,
                flow.data,
                0,
            );
            return;
        }
        if flow.gave_up {
            step.action = plain(self, flow, pkt);
            return;
        }
        // Первая часть ClientHello: задерживаем до остальных.
        flow.reasm = Reassembly {
            active: true,
            need,
            packets_at_start: flow.packets,
            data_at_start: flow.data,
            ..Reassembly::default()
        };
        flow.assembled.clear();
        flow.assembled
            .extend_from_slice(&self.crypto[..pieces.high]);
        flow.ranges.clear();
        flow.ranges
            .extend_from_slice(&pieces.ranges[..pieces.count]);
        self.hold(flow, pkt.buf, addr, false, step);
    }

    // --- Сборка запроса из частей ---------------------------------------------

    /// Кладёт текущий пакет в задержку потока. При `complete` запрос собран:
    /// задержанные пакеты уходят в `step.release`, первому достаётся воздействие.
    fn hold(
        &mut self,
        flow: &mut Flow,
        bytes: &[u8],
        addr: [u8; ADDR_LEN],
        complete: bool,
        step: &mut Step,
    ) {
        let count = flow.hold.as_ref().map_or(0, |hold| hold.packets.len());
        if !complete && count >= HOLD_PACKETS_MAX {
            self.abort(flow, step);
            return;
        }
        let now_ms = self.now_ms;
        let fresh = flow.hold.is_none();
        let hold = flow.hold.get_or_insert_with(|| {
            Box::new(Hold {
                packets: Vec::new(),
                deadline_ms: now_ms + HOLD_MS,
            })
        });
        if fresh {
            self.holds += 1;
        }
        hold.packets.push(Held {
            bytes: bytes.to_vec(),
            addr,
        });
        step.action = Decision::Hold;
        if complete {
            self.complete(flow, step);
        }
    }

    /// Отпускает задержанное как есть; больше этот поток не собирается.
    fn abort(&mut self, flow: &mut Flow, step: &mut Step) {
        let Some(hold) = flow.hold.take() else {
            return;
        };
        self.holds = self.holds.saturating_sub(1);
        flow.reasm.active = false;
        flow.gave_up = true;
        step.release
            .extend(hold.packets.into_iter().map(|held| (held, Decision::Pass)));
    }

    /// Запрос собран: читаем из него имя хоста и решаем для всего блока — один раз.
    ///
    /// Решение принимается по первому сегменту: в zapret2 задержанные сегменты
    /// после сборки проигрываются по порядку, и цепочка срабатывает на первом,
    /// остальные отбрасываются.
    fn complete(&mut self, flow: &mut Flow, step: &mut Step) {
        let Some(hold) = flow.hold.take() else {
            return;
        };
        self.holds = self.holds.saturating_sub(1);
        flow.reasm.active = false;
        step.assembled = true;
        let mut host = [0u8; HOST_MAX];
        let request = std::mem::take(&mut flow.assembled);
        let (proto, kind, name) = match flow.l7 {
            L7::Tls => (
                Proto::Tcp,
                PayloadKind::TlsClientHello,
                tls::client_hello_sni(&request),
            ),
            _ => (
                Proto::Udp,
                PayloadKind::QuicInitial,
                tls::handshake_sni(&request),
            ),
        };
        let name = name.filter(|name| name.len() <= HOST_MAX).map(|name| {
            host[..name.len()].copy_from_slice(name);
            &host[..name.len()]
        });
        let reasm = flow.reasm;
        let mut packets = hold.packets.into_iter();
        let Some(first) = packets.next() else {
            return;
        };
        let decision = match Packet::parse(&first.bytes) {
            Some(first) => self.decide(
                flow,
                &first,
                proto,
                kind,
                name,
                reasm.packets_at_start,
                reasm.data_at_start,
                reasm.seq_at_start,
            ),
            None => Decision::Pass,
        };
        // Остальные сегменты отправляются не будут, если разрез по блоку удастся.
        let rest = packets.collect();
        match decision {
            Decision::Chain {
                profile,
                kind,
                udp,
                mss,
                active,
                window,
            } => step.release.push((
                first,
                Decision::Assembled {
                    profile,
                    kind,
                    udp,
                    mss,
                    active,
                    window,
                    request,
                    rest,
                },
            )),
            other => {
                step.release.push((first, other));
                step.release
                    .extend(rest.into_iter().map(|held| (held, Decision::Pass)));
            }
        }
        // Текущий пакет уже в списке: отдельно его отправлять не нужно.
        step.action = Decision::Hold;
    }

    // --- Профиль и воздействия ------------------------------------------------

    /// Подбирает профиль, если нужно, и находит воздействия, которым этот пакет
    /// разрешён: по виду нагрузки, транспорту и пределу направления запроса.
    /// Правкам окна состояние потока сужает круг ещё и отсечениями.
    ///
    /// `request` — имя хоста из этого пакета, если в нём начинается запрос
    /// (ClientHello, запрос HTTP, Initial с ClientHello); иначе `None`. Счётчики
    /// `packets`, `data` и номер `seq` — на момент первого сегмента запроса;
    /// `pkt` — пакет, к которому относится решение.
    #[allow(clippy::too_many_arguments)]
    fn decide(
        &mut self,
        flow: &mut Flow,
        pkt: &Packet<'_>,
        proto: Proto,
        kind: PayloadKind,
        request: Option<&[u8]>,
        packets: u32,
        data: u32,
        seq: u32,
    ) -> Decision {
        // Имя хоста запоминается с первого запроса, где его стало искать. Имя
        // из запроса заменяет взятое из кэша адресов; с другим именем профиль
        // подбирается заново.
        if let Some(request) = request {
            if flow.host() != Some(request) {
                flow.set_host(Some(request));
                flow.profile = None;
            }
            flow.host_cached = false;
            // Имя пригодится другим потокам к тому же адресу — на их SYN.
            if let (Some(cache), Some(key)) = (self.ipcache.as_mut(), flow.key) {
                cache.remember(key.server, request, self.now_ms);
            }
        } else if !flow.host_known {
            flow.set_host(None);
        }
        // Имя копируется на стек: дальше поток меняется, а список профилей читается.
        let had_host = flow.host().is_some();
        let mut host = [0u8; HOST_MAX];
        let host = flow.host().map(|name| {
            host[..name.len()].copy_from_slice(name);
            &host[..name.len()]
        });
        let has_host = host.is_some();
        if flow.profile.is_none() || (!had_host && has_host) {
            flow.profile = Some(self.find_profile(flow, proto, kind, host));
            // Детектор наблюдает поток, если его имени нет в листах профиля с
            // автолистом, — каким бы профилем ни достался поток.
            let port = flow.key.map_or(0, |key| key.server_port);
            flow.watch = has_host
                && self.strategy.profiles.iter().any(|profile| {
                    profile.autolist
                        && self.selects(profile, flow, port, proto, kind)
                        && !host.is_some_and(|host| self.listed(profile, host))
                });
        }
        let Some(index) = flow.profile_index() else {
            return Decision::Pass;
        };
        let Some(profile) = self.strategy.profiles.get(usize::from(index)) else {
            return Decision::Pass;
        };
        let mut active = 0u64;
        // Биты правок окна в `active`.
        let mut window_bits = 0u64;
        for (at, action) in profile.actions.iter().enumerate() {
            if action_allows(action, kind, proto)
                && action
                    .standard
                    .out_range
                    .within(packets, data, seq, flow.seq0)
            {
                active |= 1 << at;
                window_bits |= u64::from(action.kind.is_window()) << at;
            }
        }
        // Правки окна: состояние потока решает, какие из них ещё действуют на
        // этом пакете, каким будет его окно и сбрасывается ли ClientHello.
        let window = if self.window && proto == Proto::Tcp {
            // Профиль занят: правки окна получают только то, что меняют.
            Self::window_edit(
                self.now_ms,
                &mut self.resets,
                flow,
                pkt,
                kind,
                &profile.actions,
                &mut active,
            )
        } else {
            WindowEdit::default()
        };
        // Правкам окна нечего править, а других воздействий нет: пакет проходит.
        if active & !window_bits == 0
            && window.window.is_none()
            && window.scale.is_none()
            && !window.reset
        {
            return Decision::Pass;
        }
        Decision::Chain {
            profile: usize::from(index),
            kind,
            udp: proto == Proto::Udp,
            mss: flow.segment_mss(),
            active,
            window,
        }
    }

    /// Правки окна (`Youtube WS`) для исходящего пакета: по состоянию потока
    /// выключает из `active` отсечённые воздействия и собирает правку окна.
    /// Воздействия идут по порядку цепочки, как в zapret2: умножение окна
    /// (`wssize-compensate`) читает окно до правки (`wssize`). Меняют только
    /// бюджет сбросов `resets`; `now_ms` — внутренние часы решающего.
    #[allow(clippy::too_many_arguments)]
    fn window_edit(
        now_ms: u64,
        resets: &mut Vec<ResetBudget>,
        flow: &mut Flow,
        pkt: &Packet<'_>,
        kind: PayloadKind,
        actions: &[Action],
        active: &mut u64,
    ) -> WindowEdit {
        let mut edit = WindowEdit::default();
        for (at, action) in actions.iter().enumerate() {
            if *active >> at & 1 == 0 {
                continue;
            }
            // `None` — воздействие ждёт своего пакета и остаётся в цепочке;
            // `Some` — действует (`true`) или отсеклось (`false`).
            let engaged = match action.kind {
                ActionKind::WssizeFirstRetry => Self::first_retry(now_ms, resets, flow, pkt, kind)
                    .inspect(|&reset| edit.reset |= reset),
                ActionKind::WssizeCompensate => compensate(&mut flow.window, pkt, &mut edit),
                ActionKind::Wssize => wssize(&action.args, &mut flow.window, pkt, &mut edit),
                _ => continue,
            };
            if engaged == Some(false) {
                *active &= !(1 << at);
            }
        }
        edit
    }

    /// `wssize-first-retry`: SYN отсекает воздействие до конца потока. Первый
    /// ClientHello — сегмент с его началом, только с ACK, с нагрузкой и без
    /// подписи — сбрасывается подставными RST, если известна нумерация сервера
    /// и бюджет сбросов адреса не исчерпан. Повторный ClientHello в течение двух
    /// секунд отбрасывается тоже; позже — отсекает воздействие.
    fn first_retry(
        now_ms: u64,
        resets: &mut Vec<ResetBudget>,
        flow: &mut Flow,
        pkt: &Packet<'_>,
        kind: PayloadKind,
    ) -> Option<bool> {
        if flow.window.retry_cut {
            return Some(false);
        }
        let Some(tcp) = pkt.tcp() else {
            return Some(false);
        };
        if tcp.flags & (TCP_SYN | TCP_ACK | TCP_RST) == TCP_SYN {
            flow.window.retry_cut = true;
            return Some(false);
        }
        let hello = kind == PayloadKind::TlsClientHello
            && tcp.flags & (TCP_SYN | TCP_ACK | TCP_FIN | TCP_RST) == TCP_ACK
            && !pkt.payload().is_empty()
            && !desync::authenticated(pkt);
        if !hello {
            return None;
        }
        let now_s = (now_ms / 1000) as u32;
        if let Some(at) = flow.window.reset_at {
            if now_s.wrapping_sub(at) >= RETRY_GRACE_S {
                flow.window.retry_cut = true;
                return Some(false);
            }
            return Some(true);
        }
        // Без SYN-ACK нумерация сервера неизвестна — сброс строить не из чего.
        if flow.peer.is_none() || !Self::allow_reset(now_ms, resets, flow) {
            return None;
        }
        flow.window.reset_at = Some(now_s);
        Some(true)
    }

    /// Бюджет подставных сбросов адреса назначения и порта: не больше
    /// [`RESET_LIMIT`] за [`RESET_PERIOD_S`] секунд, не больше
    /// [`RESET_DESTINATIONS`] адресов сразу. Имя хоста должно быть известно.
    fn allow_reset(now_ms: u64, resets: &mut Vec<ResetBudget>, flow: &Flow) -> bool {
        let Some(key) = flow.key.filter(|_| flow.host().is_some()) else {
            return false;
        };
        let now_s = (now_ms / 1000) as u32;
        resets.retain(|budget| now_s.wrapping_sub(budget.start_s) < RESET_PERIOD_S);
        match resets
            .iter_mut()
            .find(|budget| budget.server == key.server && budget.port == key.server_port)
        {
            Some(budget) => {
                if budget.count >= RESET_LIMIT {
                    return false;
                }
                budget.count += 1;
            }
            None => {
                if resets.len() >= RESET_DESTINATIONS {
                    return false;
                }
                resets.push(ResetBudget {
                    server: key.server,
                    port: key.server_port,
                    start_s: now_s,
                    count: 1,
                });
            }
        }
        true
    }

    /// Первый подошедший профиль — в порядке стратегии.
    fn find_profile(
        &self,
        flow: &Flow,
        proto: Proto,
        kind: PayloadKind,
        host: Option<&[u8]>,
    ) -> Option<u16> {
        let port = flow.key.map_or(0, |key| key.server_port);
        self.strategy
            .profiles
            .iter()
            .position(|profile| self.matches(profile, flow, port, proto, kind, host))
            .map(|index| index as u16)
    }

    /// Хост проходит по хостлистам профиля; автолист — часть хостлиста профиля
    /// с автолистом.
    fn listed(&self, profile: &Profile, host: &[u8]) -> bool {
        profile.lists_host(host, &|host| {
            self.autolist
                .is_some_and(|autolist| autolist.contains(host))
        })
    }

    /// Подходит ли профиль потоку: транспорт, порт назначения, протокол
    /// прикладного уровня, адрес назначения и листы.
    ///
    /// Профиль с хостлистом — включающим, исключающим или автолистом — подходит,
    /// только когда имя хоста известно и проходит по листам. Иначе он заслонял бы
    /// профили по адресу, которые идут следом: хосту вне листов достаётся
    /// профиль по адресу, как у оригинала, а не пропуск.
    fn matches(
        &self,
        profile: &Profile,
        flow: &Flow,
        port: u16,
        proto: Proto,
        kind: PayloadKind,
        host: Option<&[u8]>,
    ) -> bool {
        (!profile.has_hostlists() || host.is_some_and(|host| self.listed(profile, host)))
            && self.selects(profile, flow, port, proto, kind)
    }

    /// Подходит ли профиль потоку по адресу и транспорту — без хостлистов.
    fn selects(
        &self,
        profile: &Profile,
        flow: &Flow,
        port: u16,
        proto: Proto,
        kind: PayloadKind,
    ) -> bool {
        // Виды без своего протокола (пустые пакеты, WireGuard, DHT) подходят
        // только профилю без отбора по протоколу.
        let filter = kind.l7_filter();
        profile.proto == proto
            && profile.matches_port(port)
            && (profile.l7.is_empty() || filter.is_some_and(|filter| profile.matches_l7(filter)))
            && flow.key.is_some_and(|key| {
                profile.matches_address(key.server) && profile.matches_l3(key.server)
            })
    }

    // --- Детектор --------------------------------------------------------------

    fn fail(&mut self, flow: &mut Flow, step: &mut Step) {
        if !flow.watch || flow.verdict != Verdict::Open {
            return;
        }
        flow.verdict = Verdict::Failed;
        step.failed = true;
        let mut host = [0u8; HOST_MAX];
        let Some(name) = flow.host().filter(|name| name.len() <= HOST_MAX) else {
            return;
        };
        host[..name.len()].copy_from_slice(name);
        let name = &host[..name.len()];
        if !self.series.failure(name, self.now_ms) {
            return;
        }
        let Some(autolist) = self.autolist else {
            return;
        };
        match autolist.add(name) {
            Ok(true) => {
                step.event = Some(Event::AutolistAdded(
                    String::from_utf8_lossy(name).into_owned(),
                ))
            }
            Ok(false) => {}
            Err(error) => {
                step.event = Some(Event::AutolistError(format!(
                    "{}: {error}",
                    String::from_utf8_lossy(name)
                )))
            }
        }
    }

    fn succeed(&mut self, flow: &mut Flow) {
        if !flow.watch || flow.verdict != Verdict::Open {
            return;
        }
        flow.verdict = Verdict::Success;
        if let Some(host) = flow.host() {
            self.series.success(host);
        }
    }

    /// Входящий пакет: SYN-ACK даёт правкам окна рукопожатие сервера; RST в
    /// начале соединения и подменённый ответ HTTP — неудачи для детектора.
    fn inbound(&mut self, flow: &mut Flow, pkt: &Packet<'_>, step: &mut Step) {
        let Some(tcp) = pkt.tcp() else {
            return;
        };
        if self.window && tcp.flags & (TCP_SYN | TCP_ACK) == (TCP_SYN | TCP_ACK) {
            // Рукопожатие сервера: начало его нумерации — для подставных сбросов,
            // MSS — для предела сегмента.
            flow.peer = Some(Peer {
                seq0: tcp.seq,
                mss: desync::tcp_mss(pkt),
            });
            self.handshake(flow, pkt, tcp);
        }
        if !flow.watch || flow.verdict != Verdict::Open {
            return;
        }
        if tcp.flags & TCP_RST != 0
            || (flow.l7 == L7::Http
                && flow
                    .host()
                    .is_some_and(|host| http::is_foreign_redirect(pkt.payload(), host)))
        {
            self.fail(flow, step);
        }
    }

    /// Входящая часть `wssize-compensate`: SYN-ACK, подтверждающий SYN клиента,
    /// говорит, масштабирует ли сервер окно.
    fn handshake(&self, flow: &mut Flow, pkt: &Packet<'_>, tcp: Tcp) {
        let Some(profile) = flow
            .profile_index()
            .and_then(|index| self.strategy.profiles.get(usize::from(index)))
        else {
            return;
        };
        for action in &profile.actions {
            // Входящий предел считается от начала нумерации сервера; SYN-ACK —
            // первый пакет ответного направления.
            let in_range = flow
                .peer
                .is_some_and(|peer| action.standard.in_range.within(1, 0, tcp.seq, peer.seq0));
            if action.kind != ActionKind::WssizeCompensate
                || !action_allows(action, PayloadKind::Empty, Proto::Tcp)
                || !in_range
            {
                continue;
            }
            let state = &mut flow.window;
            if state.multiplier.is_none()
                || tcp.ack != state.syn_seq.wrapping_add(1)
                || desync::authenticated(pkt)
            {
                return;
            }
            state.scaling = desync::tcp_scale(pkt).is_some_and(|shift| shift <= 14);
        }
    }
}

/// `wssize-compensate`: SYN с множителем окна больше единицы запоминает множитель;
/// первый пакет с данными открывает счёт; после него окно каждого пакета, где
/// из флагов есть только ACK, умножается, если сервер тоже масштабирует окно.
///
/// `None` — воздействие не отсекается; правка окна — в `edit`.
fn compensate(state: &mut Window, pkt: &Packet<'_>, edit: &mut WindowEdit) -> Option<bool> {
    let Some(tcp) = pkt.tcp() else {
        return Some(false);
    };
    let payload = pkt.payload();
    let signed = desync::authenticated(pkt);
    if tcp.flags & (TCP_SYN | TCP_ACK | TCP_FIN | TCP_RST) == TCP_SYN {
        // Рукопожатие: множитель из SYN; подписанный SYN не трогается.
        if signed {
            return None;
        }
        // Состояние заводится заново, только если SYN новый или его ещё не видели.
        match desync::tcp_scale(pkt).filter(|&shift| shift <= 14) {
            Some(shift) if payload.is_empty() && shift > 1 => {
                if state.multiplier.is_none() || state.syn_seq != tcp.seq {
                    state.syn_seq = tcp.seq;
                    state.multiplier = Some(1 << (shift - 1));
                    state.scaling = false;
                    state.past_cutoff = false;
                }
            }
            _ => state.multiplier = None,
        }
        return None;
    }
    let multiplier = state.multiplier?;
    if !state.past_cutoff {
        if !payload.is_empty() && !signed {
            state.past_cutoff = true;
        }
        return None;
    }
    if !state.scaling || signed || tcp.flags & (TCP_ACK | TCP_SYN | TCP_RST) != TCP_ACK {
        return None;
    }
    // Окно умножается уже после правок предыдущих воздействий цепочки.
    let window = u32::from(edit.window.unwrap_or(tcp.window));
    if window == 0 || window == 65535 {
        return None;
    }
    let scaled = (window * u32::from(multiplier)).min(65535);
    if scaled != window {
        edit.window = Some(scaled as u16);
    }
    None
}

/// `wssize`: окно пакета — `wsize`, множитель в опции Window Scale уменьшается
/// до `scale`; после первого пакета с данными воздействие отсекается.
///
/// `None` — воздействие не отсекается; правка окна — в `edit`.
fn wssize(
    args: &Args,
    state: &mut Window,
    pkt: &Packet<'_>,
    edit: &mut WindowEdit,
) -> Option<bool> {
    if state.wssize_cut {
        return Some(false);
    }
    if let Some(wsize) = args.wsize {
        edit.window = Some(wsize);
    }
    // Множитель лежит только в SYN и SYN-ACK и только уменьшается.
    if let (Some(scale), Some(old)) = (args.scale, desync::tcp_scale(pkt)) {
        if scale < old {
            edit.scale = Some(scale);
        }
    }
    if !pkt.payload().is_empty() {
        state.wssize_cut = true;
    }
    Some(true)
}

/// Сегмент TCP с данными: увеличить счётчики потока и, если SYN не виден,
/// считать номер первого байта данных началом нумерации.
fn count_data(flow: &mut Flow, seq: u32) {
    flow.packets = flow.packets.wrapping_add(1);
    flow.data = flow.data.wrapping_add(1);
    if !flow.have_req {
        flow.seq0 = seq.wrapping_sub(1);
    }
}

/// Вид нагрузки сегмента TCP с данными — как в zapret2: у соединения TLS лишь
/// сегмент с началом ClientHello — `tls_client_hello`, у соединения HTTP каждый
/// сегмент с данными — `http_req`, остальное — «неизвестно».
fn tcp_payload_kind(connection: L7, payload: &[u8]) -> PayloadKind {
    match connection {
        L7::Tls if l7::is_client_hello_start(payload) => PayloadKind::TlsClientHello,
        L7::Http => PayloadKind::HttpRequest,
        _ => PayloadKind::Unknown,
    }
}

/// Разрешено ли воздействие этому пакету: вид нагрузки и транспорт.
fn action_allows(action: &Action, kind: PayloadKind, proto: Proto) -> bool {
    let udp = proto == Proto::Udp;
    !(action.kind.tcp_only() && udp)
        && !(action.kind.udp_only() && !udp)
        && action.standard.payload.allows(kind)
}

fn release_all(hold: Hold) -> Vec<(Held, Decision)> {
    hold.packets
        .into_iter()
        .map(|held| (held, Decision::Pass))
        .collect()
}

#[cfg(test)]
mod tests;
