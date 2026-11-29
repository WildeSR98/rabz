//! Решение по пакету: найти поток, опознать запрос, подобрать профиль и решить,
//! что делать с пакетом; заодно сообщить детектору о неудачах и успехах.
//!
//! Отбор профиля повторяет zapret (`dp_match`): профили проверяются по порядку,
//! берётся первый подошедший. Поток помнит привязанный профиль; поиск идёт
//! заново, только когда в потоке впервые становится известно имя хоста.
//!
//! Крупный запрос — ClientHello браузера около 1,8 КБ — приходит частями: по
//! сегментам TCP или по пакетам QUIC, причём имя хоста лежит в конце. Чтобы его
//! прочитать, первые части задерживаются в потоке, а когда запрос собран,
//! уходит подряд: первая часть с воздействием, остальные как есть. Не дождавшись
//! продолжения, задержанное отпускают как есть.

use crate::config::Cutoff;
use crate::detect::FailSeries;
use crate::flow::{
    ADDR_LEN, Flow, FlowKey, FlowTable, HOST_MAX, Held, Hold, L7, Reassembly, Verdict,
};
use crate::lists::AutoList;
use crate::packet::{L4, Packet, Tcp, http, l7, quic, tls};
use crate::strategy::{DetectorConfig, L7Filter, Profile, Proto, Strategy};

/// Сколько миллисекунд ждать продолжения задержанного запроса.
pub const HOLD_MS: u64 = 150;
/// Больше байт запроса не собираем — как лимит сборки в zapret.
pub const ASSEMBLY_MAX: usize = 16_384;
/// Больше пакетов одного потока не задерживаем.
const HOLD_PACKETS_MAX: usize = 8;

const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;

/// Что сделать с пакетом.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Action {
    /// Вернуть в ядро как есть.
    #[default]
    Pass,
    /// Оставить в потоке: задержан ради сборки запроса из частей.
    Hold,
    /// Применить воздействие профиля.
    /// `mss` — предел сегмента, названный в SYN потока: от него зависит перекрытие разреза.
    Desync {
        profile: usize,
        kind: L7,
        udp: bool,
        mss: Option<u16>,
    },
    /// Заменить SYN клиента SYN с приклеенными данными (режим `syndata` профиля);
    /// исходный SYN не отправляется.
    Syndata { profile: usize },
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
    /// Пакеты, задержанные раньше: отправить до текущего, каждый со своим действием.
    pub release: Vec<(Held, Action)>,
    /// Действие с текущим пакетом.
    pub action: Action,
    pub event: Option<Event>,
    /// Запрос только что собрали из частей: задержанные уходят с воздействием.
    pub assembled: bool,
    /// Детектор отметил неудачу потока (серия могла ещё не завершиться).
    pub failed: bool,
}

/// Решает по пакетам одного воркера; таблица потоков передаётся снаружи.
pub struct Decider<'a> {
    strategy: &'a Strategy,
    autolist: Option<&'a AutoList>,
    detector: DetectorConfig,
    series: FailSeries,
    now_ms: u64,
    /// Сколько потоков держат задержанные пакеты.
    holds: u32,
    /// Буфер расшифрованного пакета QUIC и буфер его кадров CRYPTO.
    clean: [u8; quic::BUFFER_LEN],
    crypto: [u8; quic::BUFFER_LEN],
}

impl<'a> Decider<'a> {
    pub fn new(strategy: &'a Strategy, autolist: Option<&'a AutoList>) -> Self {
        Self {
            strategy,
            autolist,
            detector: strategy.detector,
            series: FailSeries::new(10, strategy.detector),
            now_ms: 0,
            holds: 0,
            clean: [0; quic::BUFFER_LEN],
            crypto: [0; quic::BUFFER_LEN],
        }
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
        let (flow, evicted) = flows.get_or_insert(key, now_ms);
        if let Some(hold) = evicted {
            self.holds = self.holds.saturating_sub(1);
            step.release.extend(release_all(*hold));
        }
        flow.packets = flow.packets.wrapping_add(1);
        match pkt.l4 {
            L4::Tcp(tcp) => {
                // SYN отмечает начало нумерации и может уйти с данными (`syndata`).
                if tcp.flags & TCP_SYN != 0 {
                    flow.seq0 = tcp.seq;
                    flow.mss = crate::desync::tcp_mss(pkt);
                    step.action = self.syndata(flow, pkt, tcp.seq);
                    return step;
                }
                if pkt.payload().is_empty() {
                    return step;
                }
                flow.data = flow.data.wrapping_add(1);
                if !flow.have_req {
                    flow.seq0 = tcp.seq.wrapping_sub(1);
                }
                self.tcp(flow, pkt, tcp, addr, &mut step);
            }
            L4::Udp => {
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
    pub fn expire(&mut self, flows: &mut FlowTable, now_ms: u64) -> Vec<(Held, Action)> {
        flows
            .expire(now_ms)
            .inspect(|_| self.holds = self.holds.saturating_sub(1))
            .flat_map(|hold| hold.packets.into_iter().map(|held| (held, Action::Pass)))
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
        let host = match flow.l7 {
            L7::Tls => tls::client_hello_sni(payload),
            L7::Http => http::request_host(payload),
            _ => None,
        };
        let action = self.decide(
            flow,
            Proto::Tcp,
            flow.l7,
            host,
            false,
            flow.packets,
            flow.data,
            tcp.seq,
        );
        step.action = action;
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
        let kind = l7::classify_udp(datagram);
        flow.l7 = kind;
        // Детектор: повторные Initial без ответа; любой другой пакет — ответ получен.
        if !flow.have_req {
            flow.have_req = true;
        } else if kind == L7::Quic {
            flow.repeats = flow.repeats.saturating_add(1);
            if flow.repeats >= u32::from(self.detector.retrans_threshold) {
                self.fail(flow, step);
            }
        } else {
            self.succeed(flow);
        }
        if kind != L7::Quic {
            step.action = self.decide(
                flow,
                Proto::Udp,
                kind,
                None,
                false,
                flow.packets,
                flow.data,
                0,
            );
            return;
        }
        let Some(len) = quic::decrypt_initial(datagram, &mut self.clean) else {
            // Не расшифрован: клиент защитил пакет неподдержёным шифром.
            step.action = self.decide(
                flow,
                Proto::Udp,
                kind,
                None,
                true,
                flow.packets,
                flow.data,
                0,
            );
            return;
        };
        let Some(pieces) = quic::crypto_pieces(&self.clean[..len], &mut self.crypto) else {
            step.action = self.decide(
                flow,
                Proto::Udp,
                kind,
                None,
                true,
                flow.packets,
                flow.data,
                0,
            );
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
            step.action = self.decide(
                flow,
                Proto::Udp,
                kind,
                None,
                true,
                flow.packets,
                flow.data,
                0,
            );
            return;
        }

        if quic::coverage(&pieces.ranges[..pieces.count]) >= need {
            // ClientHello целиком в одном пакете.
            let host = tls::handshake_sni(&self.crypto[..need]).map(|host| host.to_vec());
            step.action = self.decide(
                flow,
                Proto::Udp,
                kind,
                host.as_deref(),
                false,
                flow.packets,
                flow.data,
                0,
            );
            return;
        }
        if flow.gave_up {
            step.action = self.decide(
                flow,
                Proto::Udp,
                kind,
                None,
                true,
                flow.packets,
                flow.data,
                0,
            );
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
        step.action = Action::Hold;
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
            .extend(hold.packets.into_iter().map(|held| (held, Action::Pass)));
    }

    /// Запрос собран: читаем из него имя хоста и решаем для первой части.
    fn complete(&mut self, flow: &mut Flow, step: &mut Step) {
        let Some(hold) = flow.hold.take() else {
            return;
        };
        self.holds = self.holds.saturating_sub(1);
        flow.reasm.active = false;
        step.assembled = true;
        let mut host = [0u8; HOST_MAX];
        let (kind, name) = match flow.l7 {
            L7::Tls => (L7::Tls, tls::client_hello_sni(&flow.assembled)),
            _ => (L7::Quic, tls::handshake_sni(&flow.assembled)),
        };
        let name = name.filter(|name| name.len() <= HOST_MAX).map(|name| {
            host[..name.len()].copy_from_slice(name);
            &host[..name.len()]
        });
        let reasm = flow.reasm;
        let action = self.decide(
            flow,
            if kind == L7::Tls {
                Proto::Tcp
            } else {
                Proto::Udp
            },
            kind,
            name,
            false,
            reasm.packets_at_start,
            reasm.data_at_start,
            reasm.seq_at_start,
        );
        for (index, held) in hold.packets.into_iter().enumerate() {
            step.release
                .push((held, if index == 0 { action } else { Action::Pass }));
        }
        // Текущий пакет уже в списке: отдельно его отправлять не нужно.
        step.action = Action::Hold;
    }

    // --- Профиль и воздействие -------------------------------------------------

    /// Подбирает профиль, если нужно, и решает, применять ли воздействие.
    ///
    /// `request` — имя хоста из этого пакета, если в нём начинается запрос
    /// (ClientHello, запрос HTTP, Initial с ClientHello); иначе `None`.
    /// Воздействие получает только такой пакет: остальные сегменты потока
    /// проходят как есть, даже если имя хоста в потоке уже известно.
    #[allow(clippy::too_many_arguments)]
    fn decide(
        &mut self,
        flow: &mut Flow,
        proto: Proto,
        kind: L7,
        request: Option<&[u8]>,
        unreadable: bool,
        packets: u32,
        data: u32,
        seq: u32,
    ) -> Action {
        // Имя хоста запоминается с первого запроса, где оно нашлось.
        let had_host = flow.host().is_some();
        if !flow.host_known && (proto == Proto::Tcp || kind == L7::Quic) {
            flow.set_host(request);
        }
        // Имя копируется на стек: дальше поток меняется, а список профилей читается.
        let mut host = [0u8; HOST_MAX];
        let host = flow.host().map(|name| {
            host[..name.len()].copy_from_slice(name);
            &host[..name.len()]
        });
        let has_host = host.is_some();
        let is_request = request.is_some();
        if flow.profile.is_none() || (!had_host && has_host) {
            flow.profile = Some(self.find_profile(flow, proto, kind, host));
            flow.listed = flow.profile_index().is_some_and(|index| {
                !self.strategy.profiles[index as usize].desync.autolist
                    || host.is_some_and(|host| {
                        self.strategy.profiles[index as usize].lists_host(host, &|host| {
                            self.autolist
                                .is_some_and(|autolist| autolist.contains(host))
                        })
                    })
            });
            flow.watch = has_host
                && !flow.listed
                && flow
                    .profile_index()
                    .is_some_and(|index| self.strategy.profiles[index as usize].desync.autolist);
        }
        let Some(index) = flow.profile_index() else {
            return Action::Pass;
        };
        let desync = &self.strategy.profiles[index as usize].desync;
        // Профиль с автолистом подходит любому потоку на своих портах, но
        // воздействие получает только запрос хоста из листа или из автолиста.
        if desync.autolist && !(is_request && flow.listed) {
            return Action::Pass;
        }
        // Без имени хоста HTTP и TLS не трогаются никогда; QUIC и неопознанный
        // трафик — только с «любым протоколом».
        let allowed = match kind {
            L7::Http | L7::Tls => is_request,
            L7::Quic => is_request || (unreadable && desync.any_protocol),
            L7::Unknown => desync.any_protocol,
            L7::Discord | L7::Stun => true,
            L7::Wireguard | L7::Dht => false,
        };
        if !allowed || (!desync.fake && !desync.split) {
            return Action::Pass;
        }
        if desync
            .cutoff
            .is_some_and(|cutoff| past_cutoff(cutoff, packets, data, seq, flow.seq0))
        {
            return Action::Pass;
        }
        Action::Desync {
            profile: usize::from(index),
            kind,
            udp: proto == Proto::Udp,
            mss: flow.mss,
        }
    }

    /// SYN с данными: первый подходящий потоку профиль с режимом `syndata`.
    ///
    /// SYN с данными или с опцией TCP Fast Open не трогается: их изменение
    /// ломает соединение. Профили без этого режима пропускаются — SYN без имени
    /// хоста им всё равно не на что применить, а профиль с автолистом иначе
    /// заслонял бы SYN на своих портах.
    fn syndata(&self, flow: &Flow, pkt: &Packet<'_>, seq: u32) -> Action {
        if !pkt.payload().is_empty() || crate::desync::has_fastopen(pkt) {
            return Action::Pass;
        }
        let port = flow.key.map_or(0, |key| key.server_port);
        self.strategy
            .profiles
            .iter()
            .enumerate()
            .find(|(_, profile)| {
                self.matches(profile, flow, port, Proto::Tcp, L7::Unknown, None)
                    && profile.desync.syndata
                    && !profile
                        .desync
                        .cutoff
                        .is_some_and(|cutoff| past_cutoff(cutoff, flow.packets, 0, seq, flow.seq0))
            })
            .map_or(Action::Pass, |(index, _)| Action::Syndata {
                profile: index,
            })
    }

    /// Первый подошедший профиль — в порядке стратегии.
    fn find_profile(
        &self,
        flow: &Flow,
        proto: Proto,
        kind: L7,
        host: Option<&[u8]>,
    ) -> Option<u16> {
        let port = flow.key.map_or(0, |key| key.server_port);
        self.strategy
            .profiles
            .iter()
            .position(|profile| self.matches(profile, flow, port, proto, kind, host))
            .map(|index| index as u16)
    }

    /// Подходит ли профиль потоку: транспорт, порт назначения, протокол
    /// прикладного уровня, адрес назначения и листы.
    fn matches(
        &self,
        profile: &Profile,
        flow: &Flow,
        port: u16,
        proto: Proto,
        kind: L7,
        host: Option<&[u8]>,
    ) -> bool {
        let filter = match kind {
            L7::Http => Some(L7Filter::Http),
            L7::Tls => Some(L7Filter::Tls),
            L7::Quic => Some(L7Filter::Quic),
            L7::Discord => Some(L7Filter::Discord),
            L7::Stun => Some(L7Filter::Stun),
            L7::Unknown => Some(L7Filter::Unknown),
            // Известные протоколы, которые движок не трогает, не подходят ни под какой фильтр.
            L7::Wireguard | L7::Dht => None,
        };
        profile.proto == proto
            && profile.matches_port(port)
            && (profile.l7.is_empty() || filter.is_some_and(|filter| profile.matches_l7(filter)))
            // Профиль с хостлистом не подходит, пока имя хоста неизвестно.
            && ((profile.desync.autolist || host.is_some()) || !profile.has_hostlists())
            && flow.key.is_some_and(|key| {
                profile.matches_address(key.server) && profile.matches_l3(key.server)
            })
            && (profile.desync.autolist
                || !profile.has_hostlists()
                || host.is_some_and(|host| {
                    profile.lists_host(host, &|host| {
                        self.autolist
                            .is_some_and(|autolist| autolist.contains(host))
                    })
                }))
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

    /// Входящий пакет: RST в начале соединения и подменённый ответ HTTP — неудачи.
    fn inbound(&mut self, flow: &mut Flow, pkt: &Packet<'_>, step: &mut Step) {
        if !flow.watch || flow.verdict != Verdict::Open {
            return;
        }
        let Some(tcp) = pkt.tcp() else {
            return;
        };
        if tcp.flags & TCP_RST != 0
            || (flow.l7 == L7::Http
                && flow
                    .host()
                    .is_some_and(|host| http::is_foreign_redirect(pkt.payload(), host)))
        {
            self.fail(flow, step);
        }
    }
}

/// Предел `cutoff` достигнут: воздействие для потока прекращается.
fn past_cutoff(cutoff: Cutoff, packets: u32, data: u32, seq: u32, seq0: u32) -> bool {
    let value = match cutoff.kind {
        crate::config::CutoffKind::Packets => packets,
        crate::config::CutoffKind::Data => data,
        crate::config::CutoffKind::Sequence => seq.wrapping_sub(seq0),
    };
    value >= cutoff.value
}

fn release_all(hold: Hold) -> Vec<(Held, Action)> {
    hold.packets
        .into_iter()
        .map(|held| (held, Action::Pass))
        .collect()
}

#[cfg(test)]
mod tests;
