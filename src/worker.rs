//! Воркер: поток с собственным хендлом WinDivert и цикл
//! «принял пачку — решил — отправил пачку».
//!
//! Всё состояние воркера — буферы, таблица потоков, счётчики — принадлежит
//! одному потоку и выделяется один раз до входа в цикл. Пачка, где менять ничего
//! не нужно, возвращается в ядро прямо из буфера приёма, без копирования.
//!
//! Запрос профиля превращается в серию пакетов: фейки (каждый — `fake_repeats`
//! раз), затем части разреза с перекрытием у первой, либо сам запрос без
//! изменений. Так же раскладывает запрос классический zapret.

use std::sync::{Arc, OnceLock};
use std::time::Instant;

use crate::config::{BATCH_MAX, Config, DesyncConfig, MAX_FAKE_LEN, MAX_FAKES, MAX_OVERLAP};
use crate::decide::{Action, Decider, Event, Step};
use crate::desync::{self, MAX_SPLIT_PARTS};
use crate::flow::{FlowTable, L7};
use crate::lists::AutoList;
use crate::packet::{self, Packet};
use crate::rng::Rng;
use crate::stats::Stats;
use crate::strategy::Strategy;
use crate::tlsfake;
use crate::windivert::{Address, Error, Handle, MTU_MAX, Received, RecvOp};

/// Бюджет на типичный пакет при расчёте размеров буферов; более крупные пакеты
/// просто отправляются раньше.
const PACKET_CELL: usize = 1600;
/// Бюджет на заголовки IP и TCP в одном пакете: IPv4 с опциями и TCP с опциями,
/// включая опцию MD5 signature дурения `md5sig`.
const HEADER_CELL: usize = 80;

/// Столько ошибок приёма подряд считаем неисправимыми.
const MAX_RECV_ERRORS: u32 = 64;
/// Столько неудач отправки в одной пачке считаем неисправимыми.
const MAX_SEND_FAILURES: u32 = 8;

/// Источник фейков для запроса.
enum Fakes<'a> {
    /// Файлы из профиля или заданные параметрами командной строки.
    Files(&'a [Vec<u8>]),
    /// Умолчание zapret, когда файлы не заданы.
    Default(&'static [u8]),
    /// Копия самого запроса — умолчание для TLS и HTTP.
    Original,
}

impl Fakes<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Files(files) => files.len(),
            Self::Default(_) | Self::Original => 1,
        }
    }

    fn blob(&self, index: usize) -> Option<&[u8]> {
        match self {
            Self::Files(files) => Some(files[index].as_slice()),
            Self::Default(blob) => Some(blob),
            Self::Original => None,
        }
    }
}

/// Умолчания zapret для фейков без файла.
fn default_fake(kind: L7, udp: bool) -> Option<&'static [u8]> {
    const ZEROS_256: [u8; 256] = [0; 256];
    const ZEROS_64: [u8; 64] = [0; 64];
    static QUIC: OnceLock<Vec<u8>> = OnceLock::new();
    match (kind, udp) {
        (L7::Quic, _) => Some(QUIC.get_or_init(|| {
            let mut blob = vec![0u8; 620];
            blob[0] = 0x40;
            blob
        })),
        (L7::Unknown, false) => Some(&ZEROS_256),
        (L7::Unknown, true) | (L7::Discord, _) | (L7::Stun, _) => Some(&ZEROS_64),
        // Для TLS, HTTP и известных нетронутых протоколов умолчания нет.
        _ => None,
    }
}

/// Откуда брать фейки для запроса этого вида.
fn fakes_for<'a>(desync: &'a DesyncConfig, kind: L7, udp: bool) -> Fakes<'a> {
    let files = match (kind, udp) {
        (L7::Tls, _) => &desync.fake_tls,
        (L7::Http, _) => &desync.fake_http,
        (L7::Quic, _) => &desync.fake_quic,
        (L7::Discord, _) => &desync.fake_discord,
        (L7::Stun, _) => &desync.fake_stun,
        (L7::Unknown, true) => &desync.fake_unknown_udp,
        (L7::Unknown, false) => &desync.fake_unknown,
        _ => &desync.fake_unknown_udp,
    };
    if !files.is_empty() {
        return Fakes::Files(files);
    }
    if !desync.fake_blobs.is_empty() {
        return Fakes::Files(&desync.fake_blobs);
    }
    match default_fake(kind, udp) {
        Some(blob) => Fakes::Default(blob),
        None => Fakes::Original,
    }
}

/// Сколько байт займёт вывод одного пакета в худшем случае — по всем профилям.
fn worst_output_bytes(strategy: &Strategy) -> usize {
    strategy
        .profiles
        .iter()
        .map(|profile| {
            let d = &profile.desync;
            let files = [
                &d.fake_blobs,
                &d.fake_tls,
                &d.fake_http,
                &d.fake_unknown,
                &d.fake_quic,
                &d.fake_discord,
                &d.fake_stun,
                &d.fake_unknown_udp,
            ];
            let biggest = files
                .iter()
                .map(|files| {
                    usize::from(d.fake_repeats).clamp(0, MAX_FAKES)
                        * files.iter().map(Vec::len).max().unwrap_or(MAX_FAKE_LEN)
                })
                .max()
                .unwrap_or(0);
            // `fakedsplit` добавляет фейки из шаблона вокруг каждой части: до двух
            // повторённых фейков на каждый байт запроса.
            let forged = if d.fakedsplit {
                (2 * usize::from(d.fake_repeats).min(MAX_FAKES) + 1) * (MAX_FAKE_LEN + HEADER_CELL)
            } else {
                0
            };
            biggest
                + forged
                + MAX_SPLIT_PARTS * HEADER_CELL
                + d.split_overlap.len().min(MAX_OVERLAP)
                + MTU_MAX
        })
        .max()
        .unwrap_or(MTU_MAX)
}

/// Состояние одного воркера.
pub(crate) struct Worker<'a> {
    handle: &'a Handle,
    cfg: &'a Config,
    strategy: &'a Strategy,
    stats: &'a Stats,
    /// Сообщения для журнала.
    on_event: &'a Arc<dyn Fn(String) + Send + Sync>,
    started: Instant,
    recv_buf: Box<[u8]>,
    recv_addr: Box<[Address]>,
    recv_op: RecvOp,
    /// Меняющаяся часть — отдельно от буферов приёма: пока пачка обрабатывается,
    /// буферы приёма заняты только для чтения.
    hot: Hot<'a>,
    recv_errors: u32,
}

/// Меняющаяся при обработке часть воркера.
struct Hot<'a> {
    flows: FlowTable,
    decider: Decider<'a>,
    /// Решения по пакетам текущей пачки.
    steps: Vec<Step>,
    send_buf: Box<[u8]>,
    send_addr: Box<[Address]>,
    /// Сюда пишется очередная изменённая копия пакета.
    scratch: Box<[u8]>,
    /// Сюда разворачивается шаблон `fakedsplit` на длину запроса.
    pattern: Box<[u8]>,
    /// Случайные байты для сгенерированных пакетов.
    rng: Rng,
}

impl<'a> Worker<'a> {
    /// Готовит воркера: буферы выделяются здесь и живут до остановки.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        handle: &'a Handle,
        strategy: &'a Strategy,
        autolist: Option<&'a AutoList>,
        cfg: &'a Config,
        stats: &'a Stats,
        on_event: &'a Arc<dyn Fn(String) + Send + Sync>,
    ) -> std::io::Result<Self> {
        // Меньше MTU_MAX буфер делать нельзя: пакет, не влезший в буфер, теряется.
        let recv_len = MTU_MAX.max(cfg.batch * PACKET_CELL);
        // Пачка отправки вмещает весь вывод любого одного запроса, поэтому
        // отправка никогда не разрывается посреди запроса.
        let send_len = worst_output_bytes(strategy)
            .max(cfg.batch * PACKET_CELL)
            .max(MTU_MAX);
        // С запасом на приставку перекрытия и заголовки.
        let scratch_len = MTU_MAX + HEADER_CELL + MAX_OVERLAP;
        Ok(Self {
            handle,
            cfg,
            strategy,
            stats,
            on_event,
            started: Instant::now(),
            recv_buf: vec![0; recv_len].into_boxed_slice(),
            recv_addr: vec![Address::default(); cfg.batch].into_boxed_slice(),
            recv_op: RecvOp::new()?,
            hot: Hot {
                flows: FlowTable::new(cfg.flow_bits),
                decider: Decider::new(strategy, autolist),
                steps: Vec::with_capacity(cfg.batch),
                send_buf: vec![0; send_len].into_boxed_slice(),
                send_addr: vec![Address::default(); BATCH_MAX].into_boxed_slice(),
                scratch: vec![0; scratch_len].into_boxed_slice(),
                pattern: vec![0; MTU_MAX].into_boxed_slice(),
                rng: Rng::from_entropy(),
            },
            recv_errors: 0,
        })
    }

    /// Работает до закрытия приёма; `Err` — ошибка, с которой воркер останавливается.
    pub(crate) fn run(&mut self) -> Result<(), Error> {
        let result = self.cycle();
        // На любом выходе отменяем незавершённый приём: буферы освобождаются вместе с воркером.
        self.handle.recv_cancel(&mut self.recv_op);
        result
    }

    fn cycle(&mut self) -> Result<(), Error> {
        let mut ends = [0usize; BATCH_MAX];
        loop {
            let now = self.clock_ms();
            self.drain_deadlines(now)?;
            // Пока есть задержанные пакеты, приём ждёт не дольше ближайшего срока.
            let timeout = if self.hot.decider.holds() > 0 {
                self.hot.flows.next_deadline().map(|deadline| {
                    deadline.saturating_sub(now).clamp(1, u64::from(u32::MAX)) as u32
                })
            } else {
                None
            };
            let ready = match self.receive(timeout) {
                Ok(ready) => ready,
                // Приём закрыт и очередь пуста: штатный выход.
                Err(error) if error.is_shutdown() => break,
                Err(error) => {
                    Stats::add(&self.stats.errors, 1);
                    self.recv_errors += 1;
                    // Пока приём не работает, подходящие пакеты копятся в ядре и теряются.
                    if self.recv_errors >= MAX_RECV_ERRORS {
                        self.handle.recv_cancel(&mut self.recv_op);
                        return Err(error);
                    }
                    continue;
                }
            };
            if !ready {
                continue;
            }
            self.recv_errors = 0;
            let received = self
                .handle
                .recv_take(&self.recv_op, &self.recv_buf, &self.recv_addr);
            // Время — после приёма: ожидание могло длиться долго, а по нему
            // ставится срок задержки пакетов потока.
            let now = self.clock_ms();
            // Буферы приёма заняты чтением до конца обработки: воркер передаётся по частям.
            Self::process(
                self.handle,
                self.strategy,
                self.stats,
                self.on_event.as_ref(),
                &mut self.hot,
                received,
                &mut ends,
                now,
            )?;
        }
        Ok(())
    }

    /// Миллисекунды с запуска воркера.
    fn clock_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    /// Запускает приём, если он не запущен, и ждёт пачку; `false` — истёк срок.
    fn receive(&mut self, timeout: Option<u32>) -> Result<bool, Error> {
        if !self.recv_op.is_pending() {
            let batch = self.cfg.batch;
            self.handle.recv_start(
                &mut self.recv_op,
                &mut self.recv_buf,
                &mut self.recv_addr[..batch],
            )?;
        }
        self.handle.recv_wait(&mut self.recv_op, timeout)
    }

    /// Отпускает задержанные пакеты, для которых продолжение не пришло вовремя.
    fn drain_deadlines(&mut self, now: u64) -> Result<(), Error> {
        if self.hot.decider.holds() == 0 {
            return Ok(());
        }
        let expired = self.hot.decider.expire(&mut self.hot.flows, now);
        if expired.is_empty() {
            return Ok(());
        }
        Stats::add(&self.stats.expired, expired.len() as u64);
        let hot = &mut self.hot;
        let mut sender = Sender::new(
            self.handle,
            self.strategy,
            self.stats,
            &mut hot.send_buf,
            &mut hot.send_addr,
            &mut hot.scratch,
            &mut hot.pattern,
            &mut hot.rng,
        );
        for (held, action) in expired {
            let addr = Address::from_bytes(held.addr);
            sender.emit(action, &held.bytes, &addr)?;
        }
        sender.flush()
    }

    #[allow(clippy::too_many_arguments)]
    fn process(
        handle: &Handle,
        strategy: &Strategy,
        stats: &Stats,
        on_event: &(dyn Fn(String) + Send + Sync),
        hot: &mut Hot<'_>,
        received: Received<'_>,
        ends: &mut [usize; BATCH_MAX],
        now: u64,
    ) -> Result<(), Error> {
        let buf = received.bytes();
        let addr = received.addr();
        Stats::add(&stats.batches, 1);

        // Границы пакетов — по полю длины IP-заголовка: драйвер отдаёт только пакеты,
        // у которых оно совпадает с длиной данных.
        let mut offset = 0;
        let mut parsed = 0;
        while parsed < addr.len() {
            let fits = |len: &usize| *len <= buf.len() - offset;
            match packet::ip_total_len(&buf[offset..]).filter(fits) {
                Some(len) => {
                    offset += len;
                    ends[parsed] = offset;
                    parsed += 1;
                }
                None => break,
            }
        }
        for address in &addr[..parsed] {
            Stats::add(
                if address.is_outbound() {
                    &stats.recv
                } else {
                    &stats.inbound
                },
                1,
            );
        }

        // Решения по пакетам.
        let mut untouched = parsed == addr.len();
        hot.steps.clear();
        for i in 0..parsed {
            let start = start_of(i, ends);
            let step = Packet::parse(&buf[start..ends[i]])
                .map(|pkt| {
                    hot.decider.handle(
                        &mut hot.flows,
                        &pkt,
                        addr[i].as_bytes(),
                        addr[i].is_outbound(),
                        addr[i].is_impostor(),
                        now,
                    )
                })
                .unwrap_or_default();
            // Событие или неудача детектора тоже требуют отчёта — быстрый путь их проглотил бы.
            untouched &= step.release.is_empty()
                && step.action == Action::Pass
                && step.event.is_none()
                && !step.failed;
            hot.steps.push(step);
        }

        let mut sender = Sender::new(
            handle,
            strategy,
            stats,
            &mut hot.send_buf,
            &mut hot.send_addr,
            &mut hot.scratch,
            &mut hot.pattern,
            &mut hot.rng,
        );
        // Быстрый путь: менять ничего не нужно — возвращаем прямо из буфера приёма.
        if untouched {
            return sender.pass_through(buf, addr);
        }
        // Медленный путь: каждый пакет обрабатываем вслед за задержанными до него.
        for (i, step) in hot.steps.iter().enumerate() {
            for (held, action) in &step.release {
                let held_addr = Address::from_bytes(held.addr);
                sender.emit(*action, &held.bytes, &held_addr)?;
            }
            if let Some(event) = &step.event {
                if matches!(event, Event::AutolistAdded(_)) {
                    Stats::add(&stats.autolist, 1);
                }
                on_event(describe(event));
            }
            if step.failed {
                Stats::add(&stats.failures, 1);
            }
            let bytes = &buf[start_of(i, ends)..ends[i]];
            sender.emit(step.action, bytes, &addr[i])?;
            if step.action == Action::Hold {
                Stats::add(&stats.held, 1);
            }
            if step.assembled {
                Stats::add(&stats.assembled, 1);
            }
        }
        sender.flush()?;
        // Хвост, который не разобрался, возвращаем как есть.
        if parsed < addr.len() {
            return sender.pass_through(&buf[offset..], &addr[parsed..]);
        }
        Ok(())
    }
}

fn describe(event: &Event) -> String {
    match event {
        Event::AutolistAdded(host) => format!("автолист: добавлен {host}"),
        Event::AutolistError(host) => format!("автолист: {host} — не удалось записать в файл"),
    }
}

/// Смещение начала `i`-го пакета в буфере приёма.
fn start_of(i: usize, ends: &[usize; BATCH_MAX]) -> usize {
    if i == 0 { 0 } else { ends[i - 1] }
}

/// Накопитель пачки отправки: пакеты пишутся вплотную, адреса — по одному на пакет.
struct SendBatch<'a> {
    buf: &'a mut [u8],
    addr: &'a mut [Address],
    len: usize,
    count: usize,
}

/// Отправка для одной пачки приёма: следит, что и чем возвращать в ядро.
struct Sender<'a> {
    handle: &'a Handle,
    strategy: &'a Strategy,
    stats: &'a Stats,
    out: SendBatch<'a>,
    scratch: &'a mut [u8],
    /// Шаблон `fakedsplit`, развёрнутый на длину запроса.
    pattern: &'a mut [u8],
    /// Случайные байты для сгенерированных пакетов.
    rng: &'a mut Rng,
    send_failures: u32,
    /// Последняя отправка провалилась (учтена в счётчиках).
    last_send_failed: bool,
}

impl<'a> Sender<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        handle: &'a Handle,
        strategy: &'a Strategy,
        stats: &'a Stats,
        send_buf: &'a mut [u8],
        send_addr: &'a mut [Address],
        scratch: &'a mut [u8],
        pattern: &'a mut [u8],
        rng: &'a mut Rng,
    ) -> Self {
        Self {
            handle,
            strategy,
            stats,
            out: SendBatch {
                buf: send_buf,
                addr: send_addr,
                len: 0,
                count: 0,
            },
            scratch,
            pattern,
            rng,
            send_failures: 0,
            last_send_failed: false,
        }
    }

    /// Возвращает пакеты в ядро как есть.
    fn pass_through(&mut self, packets: &[u8], addr: &[Address]) -> Result<(), Error> {
        self.send(packets, addr)
    }

    /// Отправляет пачку. Провал считает потерянные пакеты и ставит признак
    /// [`Self::last_send_failed`]; `Err` — только если возвращать пакеты
    /// больше некуда: ошибки отправки идут серией.
    fn send(&mut self, packets: &[u8], addr: &[Address]) -> Result<(), Error> {
        self.last_send_failed = false;
        match self.handle.send_ex(packets, addr) {
            Ok(()) => {
                Stats::add(&self.stats.sent, addr.len() as u64);
                self.send_failures = 0;
                Ok(())
            }
            Err(error) if error.is_ttl_expired() => {
                Stats::add(&self.stats.sent, addr.len() as u64);
                Ok(())
            }
            Err(error) => {
                Stats::add(&self.stats.dropped, addr.len() as u64);
                Stats::add(&self.stats.errors, 1);
                self.send_failures += 1;
                // Если возврат не работает, теряется каждый перехваченный пакет.
                self.last_send_failed = true;
                if self.send_failures >= MAX_SEND_FAILURES {
                    return Err(error);
                }
                Ok(())
            }
        }
    }

    /// Отправляет накопленное.
    fn flush(&mut self) -> Result<(), Error> {
        if self.out.count == 0 {
            return Ok(());
        }
        let packets: Vec<u8> = self.out.buf[..self.out.len].to_vec();
        let addr: Vec<Address> = self.out.addr[..self.out.count].to_vec();
        self.out.len = 0;
        self.out.count = 0;
        self.send(&packets, &addr)
    }

    /// Ставит пакет в очередь как есть; заполненную пачку отправляет.
    fn queue(&mut self, bytes: &[u8], addr: &Address) -> Result<(), Error> {
        if self.out.len + bytes.len() > self.out.buf.len() || self.out.count == self.out.addr.len()
        {
            self.flush()?;
        }
        // Не влезает даже в пустой буфер — отправляем напрямую, не копируя.
        if bytes.len() > self.out.buf.len() {
            return self.send(bytes, std::slice::from_ref(addr));
        }
        self.out.buf[self.out.len..self.out.len + bytes.len()].copy_from_slice(bytes);
        self.out.addr[self.out.count] = *addr;
        self.out.len += bytes.len();
        self.out.count += 1;
        Ok(())
    }

    /// Обрабатывает один пакет по решению: как есть, с воздействием или не трогает.
    fn emit(&mut self, action: Action, bytes: &[u8], addr: &Address) -> Result<(), Error> {
        match action {
            Action::Pass => self.queue(bytes, addr),
            Action::Hold => Ok(()),
            Action::Desync {
                profile,
                kind,
                udp,
                mss,
            } => self.desync(profile, kind, udp, mss, bytes, addr),
            Action::Syndata { profile } => self.syndata(profile, bytes, addr),
        }
    }

    /// Пишет в пачку отправки всё для запроса: фейки, разрез, сам запрос.
    ///
    /// Запрос с воздействием уходит своей пачкой: если ядро её не приняло, запрос
    /// отправляется ещё раз без воздействия — связь важнее воздействия.
    #[allow(clippy::too_many_arguments)]
    fn desync(
        &mut self,
        profile: usize,
        kind: L7,
        udp: bool,
        mss: Option<u16>,
        pkt_bytes: &[u8],
        addr: &Address,
    ) -> Result<(), Error> {
        self.flush()?;
        if profile >= self.strategy.profiles.len() {
            return self.queue(pkt_bytes, addr);
        }
        Stats::add(&self.stats.profile_hits[profile], 1);
        let Some(pkt) = Packet::parse(pkt_bytes) else {
            return self.queue(pkt_bytes, addr);
        };
        let d = &self.strategy.profiles[profile].desync;
        // Счётчик сгенерированных пакетов серии: по нему назначается ip_id.
        let mut generated = 0u32;
        let repeats = usize::from(d.fake_repeats);

        if d.fake && repeats > 0 {
            // Дурение по таймштампу — только для TCP и только при опции Timestamps.
            if udp || desync::fakes_possible(d, &pkt) {
                let fakes = fakes_for(d, kind, udp);
                // Сегмент длиннее MSS до провода не доходит: данные режутся, как их резал бы стек.
                let mss = if udp {
                    None
                } else {
                    desync::segment_room(mss, &pkt)
                }
                .unwrap_or(usize::MAX);
                let origin = pkt.tcp().map_or(0, |tcp| tcp.seq);
                for index in 0..fakes.len() {
                    // Пакеты фейка: пока они строятся, правеная заготовка занимает буфер шаблона.
                    let (built, failures) = {
                        // Правки фейка TLS на каждый запрос — у последней заготовки списка.
                        let mut source = fakes.blob(index);
                        if kind == L7::Tls
                            && !d.fake_tls.is_empty()
                            && index + 1 == d.fake_tls.len()
                        {
                            if let Some(len) = source.and_then(|blob| {
                                tlsfake::runtime(
                                    blob,
                                    pkt.payload(),
                                    d.tls_mod,
                                    self.rng,
                                    self.pattern,
                                )
                            }) {
                                source = Some(&self.pattern[..len]);
                            }
                        }
                        // Подпись опции MD5 signature своя у каждого фейка; повторы — те же байты.
                        let mut rewrite = desync::fake(&pkt, d, source, None);
                        if d.fooling_md5sig {
                            let mut digest = [0u8; 16];
                            self.rng.fill(&mut digest);
                            rewrite.md5sig = Some(digest);
                        }
                        let mut built = Vec::new();
                        let mut failures = 0;
                        for piece in desync::segment(&rewrite, origin, mss) {
                            let piece = desync::Rewrite {
                                ip_id: desync::generated_ip_id(d.ip_id, &pkt, generated),
                                ..piece
                            };
                            // Буфера не хватило — фейк пропускается, запрос не страдает.
                            match desync::rewrite(&pkt, self.scratch, piece) {
                                Some(result) => built.push(self.scratch[..result.len].to_vec()),
                                None => failures += 1,
                            }
                        }
                        (built, failures)
                    };
                    // Все повторы фейка — одни и те же байты, включая ip_id: так делает zapret.
                    for fake in built {
                        for _ in 0..repeats {
                            self.queue(&fake, addr)?;
                        }
                        Stats::add(&self.stats.fakes, repeats as u64);
                        generated += 1;
                    }
                    Stats::add(&self.stats.errors, failures);
                }
            } else {
                Stats::add(&self.stats.fakes_skipped, 1);
            }
        }

        let split_ok = if !udp && d.split {
            self.split(&pkt, d, kind, mss, addr, &mut generated)?
        } else {
            false
        };
        if !split_ok {
            self.queue(pkt_bytes, addr)?;
        }
        self.flush()?;
        if !self.last_send_failed {
            return Ok(());
        }
        // Ядро не приняло серию — запрос уходит без воздействия.
        self.send(pkt_bytes, std::slice::from_ref(addr))
    }

    /// Разрез запроса по режиму профиля: `multisplit` — части по порядку,
    /// `multidisorder` — те же части в обратном порядке, `fakedsplit` — части
    /// вперемешку с фейками из шаблона, `hostfakesplit` — имя хоста отдельным
    /// сегментом вперемешку с фейком чужого имени.
    ///
    /// Серия собирается целиком и только затем отправляется: не вышло собрать —
    /// запрос уходит как есть (`false`).
    fn split(
        &mut self,
        pkt: &Packet<'_>,
        d: &DesyncConfig,
        kind: L7,
        mss: Option<u16>,
        addr: &Address,
        generated: &mut u32,
    ) -> Result<bool, Error> {
        let mss_room = desync::segment_room(mss, pkt).unwrap_or(usize::MAX);
        let origin = pkt.tcp().map_or(0, |tcp| tcp.seq);
        let payload = pkt.payload();
        // Серия в элементах «изменение, повторы, фейк».
        let mut plan: Vec<(desync::Rewrite<'_>, u8, bool)> = Vec::new();
        let laid_out = if d.hostfakesplit {
            let mut segments = [desync::Segment::default(); desync::HOSTFAKESPLIT_SEGMENTS];
            // Чужое имя длиной с настоящее — в буфере шаблона.
            let laid = desync::host_span(payload, kind).and_then(|(at, len)| {
                let template = d.hfs_host.as_deref().map(str::as_bytes);
                let forged = desync::fake_host(
                    &payload[at..at + len],
                    template,
                    self.rng,
                    &mut self.pattern[..len],
                )?;
                desync::hostfakesplit(pkt, d, kind, forged, &mut segments)
            });
            match laid {
                Some(count) => {
                    for segment in &segments[..count] {
                        plan.push((segment.rewrite, segment.repeats, segment.fake));
                    }
                    true
                }
                None => false,
            }
        } else if d.fakedsplit {
            desync::fill_pattern(&mut self.pattern[..payload.len()], &d.fakedsplit_pattern);
            let mut segments = [desync::Segment::default(); desync::FAKEDSPLIT_SEGMENTS];
            match desync::fakedsplit(
                pkt,
                d,
                kind,
                mss,
                &self.pattern[..payload.len()],
                &mut segments,
            ) {
                Some(count) => {
                    for segment in &segments[..count] {
                        plan.push((segment.rewrite, segment.repeats, segment.fake));
                    }
                    true
                }
                None => false,
            }
        } else {
            let mut parts = [desync::Rewrite::default(); MAX_SPLIT_PARTS];
            match desync::multisplit(pkt, d, kind, mss, &mut parts) {
                Some(count) => {
                    for part in &parts[..count] {
                        plan.push((*part, 1, false));
                    }
                    true
                }
                None => false,
            }
        };
        if !laid_out {
            return Ok(false);
        }

        // Пакеты серии: байты, число отправок и фейк ли это.
        let mut series: Vec<(Vec<u8>, u8, bool)> = Vec::with_capacity(plan.len());
        let mut skipped = false;
        let mut built = true;
        for (rewrite, repeats, fake) in plan {
            // Фейк с дурением по таймштампу без самой опции до сервера дошёл бы — он не отправляется.
            if fake && !desync::fakes_possible(d, pkt) {
                skipped = true;
                continue;
            }
            let mut rewrite = rewrite;
            if fake && d.fooling_md5sig {
                // Подпись опции MD5 signature своя у каждого фейка; повторы — те же байты.
                let mut digest = [0u8; 16];
                self.rng.fill(&mut digest);
                rewrite.md5sig = Some(digest);
            }
            for piece in desync::segment(&rewrite, origin, mss_room) {
                let piece = desync::Rewrite {
                    ip_id: desync::generated_ip_id(d.ip_id, pkt, *generated),
                    ..piece
                };
                let Some(result) = desync::rewrite(pkt, self.scratch, piece) else {
                    built = false;
                    break;
                };
                series.push((self.scratch[..result.len].to_vec(), repeats, fake));
                *generated += 1;
            }
            if !built {
                break;
            }
        }
        if skipped {
            Stats::add(&self.stats.fakes_skipped, 1);
        }
        if !built {
            // Буфера не хватило на какую-то часть: запрос уходит целиком.
            Stats::add(&self.stats.errors, 1);
            return Ok(false);
        }
        if d.disorder {
            series.reverse();
        }
        Stats::add(&self.stats.splits, 1);
        for (bytes, repeats, fake) in &series {
            for _ in 0..*repeats {
                self.queue(bytes, addr)?;
            }
            if *fake {
                Stats::add(&self.stats.fakes, u64::from(*repeats));
            }
        }
        Ok(true)
    }

    /// SYN с данными вместо исходного SYN (режим `syndata`): сам SYN клиенту
    /// нужен, поэтому при любой неудаче — исходный пакет.
    fn syndata(&mut self, profile: usize, pkt_bytes: &[u8], addr: &Address) -> Result<(), Error> {
        self.flush()?;
        if profile >= self.strategy.profiles.len() {
            return self.queue(pkt_bytes, addr);
        }
        Stats::add(&self.stats.profile_hits[profile], 1);
        let sent = 'sent: {
            let Some(pkt) = Packet::parse(pkt_bytes) else {
                break 'sent false;
            };
            let d = &self.strategy.profiles[profile].desync;
            let repeats = usize::from(d.fake_repeats);
            if repeats == 0 || d.fake_syndata.is_empty() {
                break 'sent false;
            }
            let rewrite = desync::Rewrite {
                payload: Some(&d.fake_syndata),
                ip_id: desync::generated_ip_id(d.ip_id, &pkt, 0),
                ..desync::Rewrite::default()
            };
            let Some(result) = desync::rewrite(&pkt, self.scratch, rewrite) else {
                break 'sent false;
            };
            // Все повторы — одни и те же байты.
            let syn: Vec<u8> = self.scratch[..result.len].to_vec();
            for _ in 0..repeats {
                self.queue(&syn, addr)?;
            }
            Stats::add(&self.stats.fakes, repeats as u64);
            self.flush()?;
            !self.last_send_failed
        };
        if sent {
            return Ok(());
        }
        Stats::add(&self.stats.errors, 1);
        // Ядро не приняло серию или собрать её не вышло — идёт исходный SYN.
        self.send(pkt_bytes, std::slice::from_ref(addr))
    }
}
