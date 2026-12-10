//! Воркер: поток с собственным хендлом WinDivert и цикл
//! «принял пачку — решил — отправил пачку».
//!
//! Всё состояние воркера — буферы, таблица потоков, счётчики — принадлежит
//! одному потоку и выделяется один раз до входа в цикл. Пачка, где менять ничего
//! не нужно, возвращается в ядро прямо из буфера приёма, без копирования.
//!
//! Профиль превращает запрос в серию пакетов: воздействия цепочки исполняются
//! по порядку — у каждого свои фейки, копия запроса или разрез, — и так же
//! ложатся в провод. Воздействие, которое шлёт фейки или копию, пропускает
//! оригинал дальше по цепочке; разрез отправляет части и отбрасывает оригинал;
//! `udplen` отправляет вместо оригинала датаграмму другой длины.
//! Так раскладывает запрос zapret2.
//!
//! Правки окна (`Youtube WS`) решающий выражает правкой окна: окно несут и сам
//! пакет, и вся серия по нему, а сброс первого ClientHello отправляет вместо
//! серии подставные RST.

use std::borrow::Cow;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use crate::config::{
    Action, ActionKind, BATCH_MAX, Config, IpIdMode, MAX_FAKE_LEN, MAX_FAKES, MAX_OVERLAP,
    PayloadKind, Standard,
};
use crate::decide::{Decider, Decision, Event, Step, WindowEdit};
use crate::desync::{self, Fooling, IpIds, MAX_SPLIT_PARTS, Rewrite, Segment};
use crate::engine::StrategySlot;
use crate::flow::{FlowKey, FlowTable, Held, L7};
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
/// Наименьший сегмент, на который стек режет данные по MSS; меньше только у
/// соединений с экзотическим MTU.
const MSS_FLOOR: usize = 536;

/// Столько ошибок приёма подряд считаем неисправимыми.
const MAX_RECV_ERRORS: u32 = 64;
/// Столько неудач отправки в одной пачке считаем неисправимыми.
const MAX_SEND_FAILURES: u32 = 8;

/// Умолчания zapret для фейков без файла — только у профиля из командной строки.
fn default_fake(kind: PayloadKind, udp: bool) -> Option<&'static [u8]> {
    const ZEROS_256: [u8; 256] = [0; 256];
    const ZEROS_64: [u8; 64] = [0; 64];
    static QUIC: OnceLock<Vec<u8>> = OnceLock::new();
    match (kind, udp) {
        (PayloadKind::QuicInitial, _) => Some(QUIC.get_or_init(|| {
            let mut blob = vec![0u8; 620];
            blob[0] = 0x40;
            blob
        })),
        (PayloadKind::Unknown, false) => Some(&ZEROS_256),
        (PayloadKind::Unknown, true) | (PayloadKind::Discord, _) | (PayloadKind::Stun, _) => {
            Some(&ZEROS_64)
        }
        // Для TLS, HTTP и известных нетронутых протоколов умолчания нет.
        _ => None,
    }
}

/// Место в буфере отправки на данные `data` байт: сегментами по MSS, с заголовком на каждый.
fn segmented_bytes(data: usize) -> usize {
    data + (data / MSS_FLOOR + 1) * HEADER_CELL
}

/// Место на серию одного воздействия в худшем случае.
fn worst_action_bytes(action: &Action) -> usize {
    let repeats = usize::from(action.standard.repeats).min(MAX_FAKES);
    // Части разреза вместе — не длиннее запроса с перекрытием, плюс заголовок на каждую.
    let parts = segmented_bytes(MTU_MAX + MAX_OVERLAP) + MAX_SPLIT_PARTS * HEADER_CELL;
    match action.kind {
        ActionKind::Fake => {
            let biggest = action
                .args
                .blobs
                .iter()
                .map(Vec::len)
                .max()
                .unwrap_or(0)
                .max(MAX_FAKE_LEN);
            action.args.blobs.len().max(1) * repeats * segmented_bytes(biggest)
        }
        ActionKind::Send => repeats * segmented_bytes(MTU_MAX),
        ActionKind::Syndata => segmented_bytes(action.args.syndata.len()),
        ActionKind::Multisplit | ActionKind::Multidisorder => parts,
        // Фейки из шаблона вокруг двух частей: по два повторённых фейка на каждую
        // часть. Часть длиннее MAX_FAKE_LEN — редкость; серия тогда уходит двумя пачками.
        ActionKind::Fakedsplit => parts + 4 * repeats * segmented_bytes(MAX_FAKE_LEN),
        ActionKind::Hostfakesplit => parts + 2 * repeats * segmented_bytes(MAX_FAKE_LEN),
        ActionKind::Udplen | ActionKind::QuicUpgrade => {
            segmented_bytes(MTU_MAX) + segmented_bytes(MAX_FAKE_LEN)
        }
        ActionKind::Wssize | ActionKind::WssizeCompensate | ActionKind::WssizeFirstRetry => {
            HEADER_CELL
        }
    }
}

/// Сколько байт займёт вывод одного запроса в худшем случае — по всем профилям:
/// серия самой длинной цепочки, сам запрос и остальные сегменты собранного
/// запроса, если их придётся отправить как есть.
fn worst_output_bytes(strategy: &Strategy) -> usize {
    strategy
        .profiles
        .iter()
        .map(|profile| {
            profile
                .actions
                .iter()
                .map(worst_action_bytes)
                .sum::<usize>()
                + segmented_bytes(crate::decide::ASSEMBLY_MAX + 8 * HEADER_CELL)
        })
        .max()
        .unwrap_or(MTU_MAX)
        .max(MTU_MAX)
}

/// Состояние одного воркера.
pub(crate) struct Worker<'a> {
    handle: &'a Handle,
    cfg: &'a Config,
    /// Снимок стратегии, по которой воркер решает сейчас.
    strategy: Arc<Strategy>,
    /// Откуда приходит новая версия стратегии.
    slot: &'a StrategySlot,
    /// Номер поколения снимка.
    generation: u64,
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
    /// Сюда разворачивается шаблон `fakedsplit` на длину запроса, правится
    /// заготовка фейка и собирается чужое имя хоста.
    pattern: Box<[u8]>,
    /// Случайные байты для сгенерированных пакетов.
    rng: Rng,
}

impl<'a> Worker<'a> {
    /// Готовит воркера: буферы выделяются здесь и живут до остановки.
    ///
    /// Стратегию воркер берёт из [`StrategySlot`] и сам замечает её смену —
    /// листы перечитываются без остановки.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        handle: &'a Handle,
        slot: &'a StrategySlot,
        autolist: Option<&'a AutoList>,
        cfg: &'a Config,
        stats: &'a Stats,
        on_event: &'a Arc<dyn Fn(String) + Send + Sync>,
    ) -> std::io::Result<Self> {
        let strategy = slot.get();
        // Меньше MTU_MAX буфер делать нельзя: пакет, не влезший в буфер, теряется.
        let recv_len = MTU_MAX.max(cfg.batch * PACKET_CELL);
        // Пачка отправки вмещает весь вывод любого одного запроса, поэтому
        // отправка никогда не разрывается посреди запроса.
        let send_len = worst_output_bytes(&strategy)
            .max(cfg.batch * PACKET_CELL)
            .max(MTU_MAX);
        // С запасом на приставку перекрытия и заголовки.
        let scratch_len = MTU_MAX + HEADER_CELL + MAX_OVERLAP;
        // Решающий держит свою ссылку на тот же снимок стратегии, что и воркер.
        let decider = Decider::new(Arc::clone(&strategy), autolist);
        Ok(Self {
            handle,
            cfg,
            strategy,
            slot,
            generation: slot.generation(),
            stats,
            on_event,
            started: Instant::now(),
            recv_buf: vec![0; recv_len].into_boxed_slice(),
            recv_addr: vec![Address::default(); cfg.batch].into_boxed_slice(),
            recv_op: RecvOp::new()?,
            hot: Hot {
                flows: FlowTable::new(cfg.flow_bits),
                decider,
                steps: Vec::with_capacity(cfg.batch),
                send_buf: vec![0; send_len].into_boxed_slice(),
                send_addr: vec![Address::default(); BATCH_MAX].into_boxed_slice(),
                scratch: vec![0; scratch_len].into_boxed_slice(),
                // Самый длинный запрос сборки — ASSEMBLY_MAX; шаблон fakedsplit разворачивается на него.
                pattern: vec![0; crate::decide::ASSEMBLY_MAX].into_boxed_slice(),
                rng: Rng::from_entropy(),
            },
            recv_errors: 0,
        })
    }

    /// Берёт новую версию стратегии, если она сменилась, — перед обработкой пачки.
    fn refresh(&mut self) {
        let generation = self.slot.generation();
        if generation != self.generation {
            let fresh = self.slot.get();
            self.hot.decider.swap(Arc::clone(&fresh));
            self.strategy = fresh;
            self.generation = generation;
        }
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
            // Стратегия могла смениться, пока воркер ждал пакеты. Берём её после
            // ожидания: иначе SYN первого соединения после перечитывания листов
            // решался бы по прежнему листу, а с ним и весь поток.
            self.refresh();
            let received = self
                .handle
                .recv_take(&self.recv_op, &self.recv_buf, &self.recv_addr);
            // Время — после приёма: ожидание могло длиться долго, а по нему
            // ставится срок задержки пакетов потока.
            let now = self.clock_ms();
            // Буферы приёма заняты чтением до конца обработки: воркер передаётся по частям.
            Self::process(
                self.handle,
                &self.strategy,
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
            &self.strategy,
            self.stats,
            &mut hot.send_buf,
            &mut hot.send_addr,
            &mut hot.scratch,
            &mut hot.pattern,
            &mut hot.rng,
        );
        for (held, decision) in expired {
            let addr = Address::from_bytes(held.addr);
            sender.emit(decision, &held.bytes, &addr)?;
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
                && step.action == Decision::Pass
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
        for (i, step) in hot.steps.iter_mut().enumerate() {
            for (held, decision) in step.release.drain(..) {
                let held_addr = Address::from_bytes(held.addr);
                sender.emit(decision, &held.bytes, &held_addr)?;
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
            let decision = std::mem::take(&mut step.action);
            if decision == Decision::Hold {
                Stats::add(&stats.held, 1);
            }
            sender.emit(decision, bytes, &addr[i])?;
            if std::mem::take(&mut sender.reset_failed) {
                mark_reset_failed(&mut hot.flows, bytes, &addr[i]);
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

/// Готовый пакет серии: байты, число отправок и фейк ли это.
type Built = (Vec<u8>, u8, bool);

/// Серия пакетов, собранная по запросу цепочкой воздействий.
#[derive(Default)]
struct Series {
    /// Пакеты в порядке отправки.
    packets: Vec<Built>,
    /// Разрез удался: оригинал запроса не отправляется.
    split: bool,
    /// Изменённый оригинал: датаграмма другой длины (`udplen`), правка окна.
    /// Уходит вместо оригинала с его же заголовками.
    replaced: Option<Vec<u8>>,
    /// Оригинал не отправляется, хотя разреза не было: SYN с данными (`syndata`)
    /// ушёл вместо SYN клиента.
    dropped: bool,
    /// Фейк с дурением по таймштампу без самой опции не отправлен.
    skipped: bool,
    /// Буфера не хватило на какой-то пакет серии: запрос уходит целиком.
    broken: bool,
}

/// Что исполнить по пакету — из решения решающего.
#[derive(Clone, Copy)]
struct Chain<'a> {
    kind: PayloadKind,
    udp: bool,
    mss: Option<u16>,
    active: u64,
    /// Собранный из сегментов запрос; `None` — запрос в самом пакете.
    request: Option<&'a [u8]>,
    /// Правка окна (`Youtube WS`) из решения решающего.
    window: WindowEdit,
    /// Кусок собранного запроса после первого: на нём действуют только `send`
    /// и `udplen` — в zapret2 остальные воздействия отказываются на таких
    /// кусках (`replay_first`).
    replay: bool,
}

/// Протокол прикладного уровня для маркеров разреза.
fn l7_of(kind: PayloadKind) -> L7 {
    match kind {
        PayloadKind::HttpRequest => L7::Http,
        PayloadKind::TlsClientHello => L7::Tls,
        _ => L7::Unknown,
    }
}

/// Дурение по таймштампу задано, а опции Timestamps в сегменте нет: такое
/// дурение не сработает, и пакет с ним не отправляется.
fn ts_blind(standard: &Standard, which: Fooling, pkt: &Packet<'_>) -> bool {
    which == Fooling::Full && standard.tcp_ts.is_some() && desync::tcp_tsval(pkt).is_none()
}

/// Инструменты сборки серии: запрос, с которого снимаются заголовки, буфер и
/// генератор случайных байтов.
struct Tools<'a> {
    /// Пакет запроса; у собранного блока — его первый сегмент.
    pkt: &'a Packet<'a>,
    /// Номер последовательности первого байта запроса.
    origin: u32,
    /// Сколько данных нагрузки влезает в один сегмент.
    room: usize,
    /// Счётчик `ip_id` — общий для всей цепочки: первый сгенерированный пакет
    /// берёт номер оригинала, каждый следующий — на единицу больше.
    ids: IpIds,
    /// Правка окна — общая для всей серии: её окно несёт каждый пакет.
    window: Option<u16>,
    /// Новый множитель опции Window Scale; у пакетов без опции игнорируется.
    scale: Option<u8>,
    rng: &'a mut Rng,
    scratch: &'a mut [u8],
    /// Буфера не хватило на какой-то пакет.
    broken: bool,
}

impl<'a> Tools<'a> {
    /// Собирает пакеты элемента серии: дурение, нарезка по MSS, `ip_id`.
    /// `None` — буфера не хватило.
    fn packets(&mut self, segment: &Segment<'_>, standard: &Standard) -> Option<Vec<Built>> {
        let Some(mut rewrite) = desync::fooling(
            segment.fooling,
            standard,
            self.pkt,
            self.rng,
            segment.rewrite,
        ) else {
            // Дурение по таймштампу без опции: элемент не отправляется.
            return Some(Vec::new());
        };
        rewrite.window = self.window;
        rewrite.scale = self.scale;
        let mut packets = Vec::new();
        for mut piece in desync::segment(&rewrite, self.origin, self.room) {
            piece.ip_id = self.ids.assign(standard.ip_id, self.pkt, self.rng);
            let Some(result) = desync::rewrite(self.pkt, self.scratch, piece) else {
                self.broken = true;
                return None;
            };
            packets.push((
                self.scratch[..result.len].to_vec(),
                segment.repeats,
                segment.fake,
            ));
        }
        Some(packets)
    }
}

/// Фейки воздействия `fake`: своя серия на каждую заготовку.
#[allow(clippy::too_many_arguments)]
fn fakes(
    action: &Action,
    kind: PayloadKind,
    udp: bool,
    request: &[u8],
    tools: &mut Tools<'_>,
    pattern: &mut [u8],
    series: &mut Series,
) {
    let args = &action.args;
    // Без заготовок (профиль из командной строки) — умолчание zapret или копия
    // запроса, укороченная до `fake-len`.
    for at in 0..args.blobs.len().max(1) {
        let mut source = args.blobs.get(at).map(Vec::as_slice);
        // Правки заготовки по ClientHello запроса — в буфере шаблона.
        if kind == PayloadKind::TlsClientHello && (args.tls_mod.rnd || args.tls_mod.dup_sid) {
            if let Some(blob) = source {
                if let Some(len) =
                    tlsfake::runtime(blob, request, &args.tls_mod, tools.rng, pattern)
                {
                    source = Some(&pattern[..len]);
                }
            }
        }
        let copy = source.is_none().then(|| {
            let len = if args.fake_len == 0 {
                request.len()
            } else {
                request.len().min(args.fake_len)
            };
            &request[..len]
        });
        let Some(blob) = source.or(copy).or(default_fake(kind, udp)) else {
            continue;
        };
        // Дурение по таймштампу без опции: фейк не отправляется.
        if ts_blind(&action.standard, Fooling::Full, tools.pkt) {
            series.skipped = true;
            continue;
        }
        let segment = Segment {
            rewrite: Rewrite {
                payload: Some(blob),
                ttl: args.fake_ttl,
                ..Rewrite::default()
            },
            repeats: action.standard.repeats,
            fake: true,
            fooling: Fooling::Full,
        };
        let Some(packets) = tools.packets(&segment, &action.standard) else {
            break;
        };
        series.packets.extend(packets);
    }
}

/// Разрез `multisplit` и `multidisorder` (та отправляет части с последней).
/// Части несут полное дурение воздействия; без опции таймштампа оно не
/// сработает — разрез не делается.
#[allow(clippy::too_many_arguments)]
fn split(
    action: &Action,
    request: &[u8],
    l7: L7,
    header_len: usize,
    mss: Option<u16>,
    tools: &mut Tools<'_>,
    series: &mut Series,
) {
    if ts_blind(&action.standard, Fooling::Full, tools.pkt) {
        series.skipped = true;
        return;
    }
    let mut parts = [Rewrite::default(); MAX_SPLIT_PARTS];
    let Some(count) = desync::multisplit(
        request,
        tools.origin,
        l7,
        &action.args,
        header_len,
        mss,
        &mut parts,
    ) else {
        return;
    };
    let mut ordered: Vec<Rewrite<'_>> = parts[..count].to_vec();
    if action.kind == ActionKind::Multidisorder {
        ordered.reverse();
    }
    for rewrite in ordered {
        let segment = Segment {
            rewrite,
            repeats: action.standard.repeats,
            fake: false,
            fooling: Fooling::Full,
        };
        let Some(packets) = tools.packets(&segment, &action.standard) else {
            break;
        };
        series.packets.extend(packets);
    }
    series.split = true;
}

/// Разрез с фейками `fakedsplit`.
#[allow(clippy::too_many_arguments)]
fn fakedsplit(
    action: &Action,
    request: &[u8],
    l7: L7,
    header_len: usize,
    mss: Option<u16>,
    tools: &mut Tools<'_>,
    pattern: &mut [u8],
    series: &mut Series,
) {
    // Шаблон фейков — развёрнутый на длину запроса узор.
    let Some(pattern) = pattern.get_mut(..request.len()) else {
        return;
    };
    desync::fill_pattern(pattern, &action.args.fakedsplit_pattern);
    let mut segments = [Segment::default(); desync::FAKEDSPLIT_SEGMENTS];
    let Some(count) = desync::fakedsplit(
        request,
        tools.origin,
        l7,
        action,
        pattern,
        header_len,
        mss,
        &mut segments,
    ) else {
        return;
    };
    for segment in &segments[..count] {
        if segment.fake && ts_blind(&action.standard, Fooling::Full, tools.pkt) {
            series.skipped = true;
            continue;
        }
        let Some(packets) = tools.packets(segment, &action.standard) else {
            break;
        };
        series.packets.extend(packets);
    }
    series.split = true;
}

/// Разрез по имени хоста `hostfakesplit`.
#[allow(clippy::too_many_arguments)]
fn hostfakesplit(
    action: &Action,
    request: &[u8],
    l7: L7,
    tools: &mut Tools<'_>,
    pattern: &mut [u8],
    series: &mut Series,
) {
    // Чужое имя длиной с настоящее — в буфере шаблона.
    let Some((at, len)) = desync::host_span(request, l7) else {
        return;
    };
    let forged = pattern.get_mut(..len).and_then(|out| {
        desync::fake_host(
            &request[at..at + len],
            action.args.host.as_deref().map(str::as_bytes),
            tools.rng,
            out,
        )
    });
    let Some(forged) = forged else {
        return;
    };
    let mut segments = [Segment::default(); desync::HOSTFAKESPLIT_SEGMENTS];
    let Some(count) =
        desync::hostfakesplit(request, tools.origin, l7, action, forged, &mut segments)
    else {
        return;
    };
    for segment in &segments[..count] {
        if segment.fake && ts_blind(&action.standard, Fooling::Full, tools.pkt) {
            series.skipped = true;
            continue;
        }
        let Some(packets) = tools.packets(segment, &action.standard) else {
            break;
        };
        series.packets.extend(packets);
    }
    series.split = true;
}

/// Воздействие `syndata`: SYN с приклеенными данными вместо SYN клиента —
/// столько раз, сколько повторов у воздействия, с дурением воздействия.
/// Действует только на SYN без нагрузки. Данные не режутся по MSS: SYN с
/// данными должен уйти одним пакетом.
fn syndata(action: &Action, pkt: &Packet<'_>, tools: &mut Tools<'_>, series: &mut Series) {
    if action.standard.repeats == 0 || action.args.syndata.is_empty() {
        return;
    }
    let is_syn = pkt
        .tcp()
        .is_some_and(|tcp| tcp.flags & 0x03 == 0x02 && pkt.payload().is_empty());
    if !is_syn {
        return;
    }
    let segment = Segment {
        rewrite: Rewrite {
            payload: Some(&action.args.syndata),
            ..Rewrite::default()
        },
        repeats: action.standard.repeats,
        fake: true,
        fooling: Fooling::Full,
    };
    // `ip_id` воздействия на SYN с данными не действует: zapret2 в `syndata`
    // номер не назначает, SYN уходит с номером оригинала.
    let standard = Standard {
        ip_id: IpIdMode::Keep,
        ..action.standard.clone()
    };
    let room = std::mem::replace(&mut tools.room, usize::MAX);
    let packets = tools.packets(&segment, &standard);
    tools.room = room;
    if let Some(mut packets) = packets.filter(|packets| packets.len() == 1) {
        series.packets.append(&mut packets);
        series.dropped = true;
    }
}

/// Копия запроса воздействия `send`: полное дурение воздействия, а без своего
/// `ip_id` — номер оригинала. Сам запрос проходит вслед за копией.
fn send(action: &Action, datagram: &[u8], tools: &mut Tools<'_>, series: &mut Series) {
    // Дурение по таймштампу без опции: копия не отправляется.
    if ts_blind(&action.standard, Fooling::Full, tools.pkt) {
        series.skipped = true;
        return;
    }
    let segment = Segment {
        rewrite: Rewrite {
            payload: Some(datagram),
            ..Rewrite::default()
        },
        repeats: action.standard.repeats,
        fake: true,
        fooling: Fooling::Full,
    };
    if let Some(packets) = tools.packets(&segment, &action.standard) {
        series.packets.extend(packets);
    }
}

/// Фейк воздействия `quic-upgrade`: заголовок Initial запроса с признаком
/// второй версии и нулями до 1200 байт — с дурением и `ip_id` воздействия.
fn quic_upgrade(
    action: &Action,
    datagram: &[u8],
    tools: &mut Tools<'_>,
    pattern: &mut [u8],
    series: &mut Series,
) {
    let Some(payload) = desync::quic_upgrade(datagram, pattern) else {
        return;
    };
    let segment = Segment {
        rewrite: Rewrite {
            payload: Some(payload),
            ..Rewrite::default()
        },
        repeats: action.standard.repeats,
        fake: true,
        fooling: Fooling::Full,
    };
    if let Some(packets) = tools.packets(&segment, &action.standard) {
        series.packets.extend(packets);
    }
}

/// Новая нагрузка датаграммы воздействия `udplen` — `None`, если по длине
/// датаграмма не подходит и оригинал её не меняет.
fn udplen(action: &Action, datagram: &[u8], out: &mut [u8]) -> Option<Vec<u8>> {
    let args = &action.args;
    desync::udplen(
        datagram,
        args.increment,
        args.min,
        args.max,
        &args.pattern,
        out,
    )
    .map(|longer| longer.to_vec())
}

/// Исполняет цепочку воздействий по запросу и собирает серию пакетов — без
/// всякой отправки, поэтому раскладку серии можно сверить с оригиналом.
///
/// Запрос — `chain.request` целиком (сегмент или блок, собранный из сегментов)
/// с заголовками пакета `pkt`; воздействия идут по порядку, лишь отмеченные
/// в маске `chain.active`. Каждый сгенерированный пакет ложится в серию вслед
/// за предыдущим: порядок серии — это порядок провода.
fn build_series(
    actions: &[Action],
    chain: &Chain<'_>,
    pkt: &Packet<'_>,
    rng: &mut Rng,
    scratch: &mut [u8],
    pattern: &mut [u8],
) -> Series {
    let request = chain.request.unwrap_or_else(|| pkt.payload());
    let origin = pkt.tcp().map_or(0, |tcp| tcp.seq);
    // Сегмент длиннее MSS до провода не доходит: данные режутся, как их резал бы
    // стек. Датаграмма UDP не режется.
    let room = if chain.udp {
        usize::MAX
    } else {
        desync::segment_room(chain.mss, pkt).unwrap_or(usize::MAX)
    };
    let mss = if chain.udp { None } else { chain.mss };
    let l7 = l7_of(chain.kind);
    let mut tools = Tools {
        pkt,
        origin,
        room,
        ids: IpIds::default(),
        window: chain.window.window,
        scale: chain.window.scale,
        rng,
        scratch,
        broken: false,
    };
    let mut series = Series::default();
    // Копия `send`, `quic-upgrade` и `udplen` работают с тем, что несёт сам
    // пакет, а не с собранным блоком; после `udplen` — с изменённой датаграммой.
    let mut datagram: Cow<'_, [u8]> = Cow::Borrowed(pkt.payload());
    for (index, action) in actions.iter().enumerate() {
        if chain.active >> index & 1 == 0 {
            continue;
        }
        // Кусок собранного запроса после первого: только `send` и `udplen`.
        if chain.replay && !matches!(action.kind, ActionKind::Send | ActionKind::Udplen) {
            continue;
        }
        match action.kind {
            ActionKind::Fake => fakes(
                action,
                chain.kind,
                chain.udp,
                request,
                &mut tools,
                pattern,
                &mut series,
            ),
            ActionKind::Multisplit | ActionKind::Multidisorder => split(
                action,
                request,
                l7,
                pkt.payload,
                mss,
                &mut tools,
                &mut series,
            ),
            ActionKind::Fakedsplit => fakedsplit(
                action,
                request,
                l7,
                pkt.payload,
                mss,
                &mut tools,
                pattern,
                &mut series,
            ),
            ActionKind::Hostfakesplit => {
                hostfakesplit(action, request, l7, &mut tools, pattern, &mut series)
            }
            ActionKind::Send => send(action, &datagram, &mut tools, &mut series),
            ActionKind::QuicUpgrade => {
                quic_upgrade(action, &datagram, &mut tools, pattern, &mut series)
            }
            ActionKind::Udplen => {
                if let Some(longer) = udplen(action, &datagram, pattern) {
                    datagram = Cow::Owned(longer);
                }
            }
            // Правки окна решающий уже учёл в `chain.window`.
            ActionKind::Wssize | ActionKind::WssizeCompensate | ActionKind::WssizeFirstRetry => {}
            // SYN с данными исполняется на самом SYN.
            ActionKind::Syndata => syndata(action, pkt, &mut tools, &mut series),
        }
        if tools.broken {
            // Серии не будет: запрос уходит целиком, ничего не отбрасывается.
            series.split = false;
            break;
        }
    }
    // Изменённый оригинал — с заголовками и `ip_id` оригинала: датаграмма другой
    // длины (`udplen`), окно и множитель окна.
    let edit = Rewrite {
        payload: match &datagram {
            Cow::Borrowed(_) => None,
            Cow::Owned(longer) => Some(longer.as_slice()),
        },
        window: chain.window.window,
        scale: chain.window.scale,
        ..Rewrite::default()
    };
    let sent = edit.payload.is_some() || edit.window.is_some() || edit.scale.is_some();
    if sent && !series.split && !series.dropped {
        let rewritten = desync::rewrite(pkt, tools.scratch, edit);
        match rewritten {
            // Правка ничего не изменила — идёт исходный пакет.
            Some(result) if tools.scratch[..result.len] != pkt.buf[..] => {
                series.replaced = Some(tools.scratch[..result.len].to_vec())
            }
            Some(_) => {}
            None => {
                tools.broken = true;
                series.split = false;
            }
        }
    }
    series.broken = tools.broken;
    series
}

/// Дальний кусок собранного запроса — пакет после первого. В zapret2 после сборки
/// задержанные пакеты проигрываются по порядку: цепочка срабатывает на первом,
/// а на остальных отказываются все воздействия, кроме `send` и `udplen`
/// (`replay_first` в `zapret-antidpi.lua`): `send` шлёт копию куска, `udplen`
/// меняет сам кусок, правка окна — тоже. Копии и изменённый кусок — в серии;
/// разреза здесь не бывает.
fn replay_series(
    actions: &[Action],
    chain: &Chain<'_>,
    pkt: &Packet<'_>,
    rng: &mut Rng,
    scratch: &mut [u8],
    pattern: &mut [u8],
) -> Series {
    let replay = Chain {
        request: None,
        replay: true,
        ..*chain
    };
    build_series(actions, &replay, pkt, rng, scratch, pattern)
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
    /// Подставной сброс не удался: RST в свой стек не отправился. Отправка
    /// докладывает об этом воркеру — тот отмечает сброс неудавшимся в состоянии потока.
    reset_failed: bool,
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
            reset_failed: false,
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

    /// Возвращает запрос как есть — и остальные сегменты собранного запроса.
    fn pass(&mut self, pkt_bytes: &[u8], addr: &Address, rest: &[Held]) -> Result<(), Error> {
        self.queue(pkt_bytes, addr)?;
        for held in rest {
            let held_addr = Address::from_bytes(held.addr);
            self.queue(&held.bytes, &held_addr)?;
        }
        Ok(())
    }

    /// Обрабатывает один пакет по решению: как есть, с воздействием или не трогать.
    fn emit(&mut self, decision: Decision, bytes: &[u8], addr: &Address) -> Result<(), Error> {
        match decision {
            Decision::Pass => self.queue(bytes, addr),
            Decision::Hold => Ok(()),
            Decision::Chain {
                profile,
                kind,
                udp,
                mss,
                active,
                window,
            } => self.chain(
                profile,
                Chain {
                    kind,
                    udp,
                    mss,
                    active,
                    request: None,
                    window,
                    replay: false,
                },
                bytes,
                addr,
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
            } => self.chain(
                profile,
                Chain {
                    kind,
                    udp,
                    mss,
                    active,
                    request: Some(&request),
                    window,
                    replay: false,
                },
                bytes,
                addr,
                &rest,
            ),
        }
    }

    /// Исполняет цепочку воздействий профиля по запросу.
    ///
    /// Запрос с воздействием уходит своей пачкой: если ядро её не приняло, запрос
    /// отправляется ещё раз без воздействия — связь важнее воздействия.
    fn chain(
        &mut self,
        profile: usize,
        chain: Chain<'_>,
        pkt_bytes: &[u8],
        addr: &Address,
        rest: &[Held],
    ) -> Result<(), Error> {
        self.flush()?;
        let Some(actions) = self
            .strategy
            .profiles
            .get(profile)
            .map(|profile| &profile.actions[..])
        else {
            return self.pass(pkt_bytes, addr, rest);
        };
        let Some(pkt) = Packet::parse(pkt_bytes) else {
            return self.pass(pkt_bytes, addr, rest);
        };
        if chain.window.reset {
            // Первый ClientHello сбрасывается подставными RST: остальные
            // воздействия на нём отменены, сам пакет не отправляется.
            if self.forged_resets(&pkt, addr)? {
                return self.flush();
            }
            // RST в свой стек не отправился — сброса не было: пакет идёт по цепочке.
        }
        let series = build_series(actions, &chain, &pkt, self.rng, self.scratch, self.pattern);
        if series.broken {
            // Буфера не хватило на какой-то пакет серии: запрос уходит целиком.
            Stats::add(&self.stats.errors, 1);
            return self.pass(pkt_bytes, addr, rest);
        }
        Stats::add(&self.stats.profile_hits[profile], 1);
        if series.skipped {
            Stats::add(&self.stats.fakes_skipped, 1);
        }
        self.queue_copies(&series, addr)?;
        if series.split {
            // Части разреза ушли: запрос и остальные сегменты собранного блока
            // не отправляются.
            Stats::add(&self.stats.splits, 1);
        } else if series.dropped {
            // SYN с данными ушёл вместо SYN клиента.
        } else {
            // Изменённый оригинал — датаграмма другой длины, правка окна — уходит вместо исходного.
            self.queue(series.replaced.as_deref().unwrap_or(pkt_bytes), addr)?;
            // Дальние куски собранного запроса: `send` и `udplen` действуют и на них.
            for held in rest {
                let held_addr = Address::from_bytes(held.addr);
                let replay = Packet::parse(&held.bytes)
                    .map(|pkt| {
                        replay_series(actions, &chain, &pkt, self.rng, self.scratch, self.pattern)
                    })
                    .unwrap_or_default();
                if replay.broken {
                    // Буфера не хватило: кусок уходит как есть.
                    self.queue(&held.bytes, &held_addr)?;
                    continue;
                }
                self.queue_copies(&replay, &held_addr)?;
                self.queue(
                    replay.replaced.as_deref().unwrap_or(&held.bytes),
                    &held_addr,
                )?;
            }
        }
        self.flush()?;
        if !self.last_send_failed {
            return Ok(());
        }
        // Ядро не приняло серию — запрос уходит без воздействия.
        self.pass(pkt_bytes, addr, rest)
    }

    /// Ставит в пачку сгенерированные пакеты серии — все повторы одними и теми
    /// же байтами, включая `ip_id`: так делает оригинал.
    fn queue_copies(&mut self, series: &Series, addr: &Address) -> Result<(), Error> {
        for (bytes, repeats, fake) in &series.packets {
            for _ in 0..*repeats {
                self.queue(bytes, addr)?;
            }
            if *fake {
                Stats::add(&self.stats.fakes, u64::from(*repeats));
            }
        }
        Ok(())
    }

    /// Подставные сбросы первого ClientHello (`wssize-first-retry`): RST сервера —
    /// в свой стек, как входящий пакет, затем RST+ACK — в провод. Оба без опций,
    /// с окном 0, TTL и `ip_id` оригинала.
    ///
    /// `false` — сброса не было: RST в свой стек отправить не удалось. Тогда
    /// ставится [`Self::reset_failed`], а пакет идёт по цепочке дальше.
    fn forged_resets(&mut self, pkt: &Packet<'_>, addr: &Address) -> Result<bool, Error> {
        let Some(len) = desync::forged_reset(pkt, self.scratch, true) else {
            self.reset_failed = true;
            return Ok(false);
        };
        let inbound = self.scratch[..len].to_vec();
        self.send(&inbound, std::slice::from_ref(&addr.to_inbound()))?;
        if self.last_send_failed {
            self.reset_failed = true;
            return Ok(false);
        }
        let Some(len) = desync::forged_reset(pkt, self.scratch, false) else {
            return Ok(true);
        };
        let outbound = self.scratch[..len].to_vec();
        self.send(&outbound, std::slice::from_ref(addr))?;
        Stats::add(&self.stats.resets, 1);
        Ok(true)
    }
}

/// Отмечает в состоянии потока неудавшийся подставной сброс: `wssize-first-retry`
/// больше не сработает в этом потоке.
fn mark_reset_failed(flows: &mut FlowTable, bytes: &[u8], addr: &Address) {
    let Some(pkt) = Packet::parse(bytes) else {
        return;
    };
    if let Some(flow) = flows.get_mut(&FlowKey::new(&pkt, addr.is_outbound())) {
        flow.window.retry_cut = true;
        flow.window.reset_at = None;
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod wire;
