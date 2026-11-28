//! Воркер: поток с собственным хендлом WinDivert и циклом
//! «принял пачку — решил — отправил пачку».
//!
//! Всё состояние воркера — буферы, кэш вердиктов, счётчики — принадлежит одному
//! потоку и выделяется один раз до входа в цикл. В цикле нет ни аллокаций, ни
//! блокировок: пакеты, которые не нужно менять, возвращаются в ядро прямо из
//! буфера приёма, без копирования.
//!
//! Запрос из листа превращается в серию пакетов: фейки (каждый — `fake_repeats`
//! раз), затем части разреза с перекрытием у первой. Так же раскладывает
//! запрос классический zapret.

use crate::config::{
    BATCH_MAX, Config, DesyncConfig, MAX_FAKE_FILES, MAX_FAKE_LEN, MAX_FAKES, MAX_OVERLAP,
    MAX_SPLIT_POSITIONS,
};
use crate::decide::{Action, Decider};
use crate::desync::{self, MAX_SPLIT_PARTS};
use crate::lists::Lists;
use crate::packet::{self, Packet};
use crate::stats::Stats;
use crate::windivert::{Address, Error, Handle, MTU_MAX, Received};

/// Бюджет на типичный пакет при расчёте размеров буферов; более крупные пакеты
/// просто отправляются раньше.
const PACKET_CELL: usize = 1600;
/// Бюджет на заголовки IP и TCP в одном пакете: IPv4 с опциями и TCP с опциями.
const HEADER_CELL: usize = 60;

/// Столько ошибок приёма подряд считаем неисправимыми.
const MAX_RECV_ERRORS: u32 = 64;
/// Столько неудач возврата подряд считаем неисправимыми.
const MAX_SEND_FAILURES: u32 = 8;

/// Сколько пакетов может породить один входящий в худшем случае: фейки,
/// части разреза и сам пакет.
fn max_outputs_per_packet(cfg: &Config) -> usize {
    let d = &cfg.desync;
    let sources = d.fake_blobs.len().clamp(1, MAX_FAKE_FILES);
    let fakes = usize::from(d.fake_repeats).clamp(0, MAX_FAKES) * sources;
    1 + fakes + (d.split_positions.len().min(MAX_SPLIT_POSITIONS) + 1)
}

/// Сколько байт займёт вывод одного пакета в худшем случае.
fn worst_output_bytes(cfg: &Config) -> usize {
    let d = &cfg.desync;
    let sources = d.fake_blobs.len().clamp(1, MAX_FAKE_FILES);
    let fakes = usize::from(d.fake_repeats).clamp(0, MAX_FAKES) * sources;
    fakes * (HEADER_CELL + MAX_FAKE_LEN)
        + MAX_SPLIT_PARTS * HEADER_CELL
        + d.split_overlap.len().min(MAX_OVERLAP)
        + MTU_MAX
}

/// Состояние одного воркера.
pub(crate) struct Worker<'a> {
    handle: &'a Handle,
    cfg: &'a Config,
    stats: &'a Stats,
    recv_buf: Box<[u8]>,
    recv_addr: Box<[Address]>,
    /// Меняющаяся часть — отдельно от буферов приёма: пока пачка обрабатывается,
    /// буферы приёма заняты только для чтения.
    hot: Hot<'a>,
    recv_errors: u32,
}

/// Меняющаяся при обработке часть воркера.
struct Hot<'a> {
    decider: Decider<'a>,
    send_buf: Box<[u8]>,
    send_addr: Box<[Address]>,
    /// Сюда пишется очередная изменённая копия пакета.
    scratch: Box<[u8]>,
    /// Отметки счётчиков кэша, до которых они уже учтены в [`Stats`].
    cache_marks: (u64, u64),
}

impl<'a> Worker<'a> {
    /// Готовит воркера: буферы выделяются здесь и живут до остановки.
    pub(crate) fn new(
        handle: &'a Handle,
        lists: &'a Lists,
        cfg: &'a Config,
        stats: &'a Stats,
    ) -> Self {
        let batch = cfg.batch;
        // Меньше MTU_MAX буфер делать нельзя: пакет, не влезший в буфер, теряется.
        let recv_len = MTU_MAX.max(batch * PACKET_CELL);
        // Пачка отправки вмещает весь вывод любого одного пакета, поэтому
        // отправка никогда не разрывается посреди пакета.
        let send_len = worst_output_bytes(cfg)
            .max(batch * max_outputs_per_packet(cfg) * PACKET_CELL)
            .max(MTU_MAX);
        // С запасом на приставку перекрытия и заголовки.
        let scratch_len = MTU_MAX + HEADER_CELL + MAX_OVERLAP;
        Self {
            handle,
            cfg,
            stats,
            recv_buf: vec![0; recv_len].into_boxed_slice(),
            recv_addr: vec![Address::default(); batch].into_boxed_slice(),
            hot: Hot {
                decider: Decider::new(lists, cfg.tcp_ipset, cfg.udp_ipset, cfg.cache_bits),
                send_buf: vec![0; send_len].into_boxed_slice(),
                send_addr: vec![Address::default(); BATCH_MAX].into_boxed_slice(),
                scratch: vec![0; scratch_len].into_boxed_slice(),
                cache_marks: (0, 0),
            },
            recv_errors: 0,
        }
    }

    /// Работает до закрытия приёма; `Err` — ошибка, с которой воркер останавливается.
    pub(crate) fn run(&mut self) -> Result<(), Error> {
        let batch = self.cfg.batch;
        let mut ends = [0usize; BATCH_MAX];
        let mut actions = [Action::PASS; BATCH_MAX];
        loop {
            let received = match self
                .handle
                .recv_ex(&mut self.recv_buf, &mut self.recv_addr[..batch])
            {
                Ok(received) => received,
                // Приём закрыт и очередь пуста: штатный выход.
                Err(error) if error.is_shutdown() => return Ok(()),
                Err(error) => {
                    Stats::add(&self.stats.errors, 1);
                    self.recv_errors += 1;
                    // Пока приём не работает, подходящие пакеты копятся в ядре и теряются.
                    if self.recv_errors >= MAX_RECV_ERRORS {
                        return Err(error);
                    }
                    continue;
                }
            };
            self.recv_errors = 0;
            Self::process(
                self.handle,
                self.cfg,
                self.stats,
                &mut self.hot,
                received,
                &mut ends,
                &mut actions,
            )?;
        }
    }

    fn process(
        handle: &Handle,
        cfg: &Config,
        stats: &Stats,
        hot: &mut Hot<'_>,
        received: Received<'_>,
        ends: &mut [usize; BATCH_MAX],
        actions: &mut [Action; BATCH_MAX],
    ) -> Result<(), Error> {
        let buf = received.bytes();
        let addr = received.addr();
        let count = addr.len();
        Stats::add(&stats.batches, 1);
        Stats::add(&stats.recv, count as u64);

        // Границы пакетов — по полю длины IP-заголовка: драйвер отдаёт только пакеты,
        // у которых оно совпадает с длиной данных.
        let mut offset = 0;
        let mut parsed = 0;
        while parsed < count {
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

        // Решения по пакетам.
        let mut modified = false;
        for i in 0..parsed {
            let start = start_of(i, ends);
            let action = Packet::parse(&buf[start..ends[i]]).map_or(Action::PASS, |pkt| {
                hot.decider.decide(&pkt, addr[i].is_impostor())
            });
            actions[i] = action;
            modified |= action != Action::PASS;
        }
        let (hits, misses) = hot.decider.cache.hits_misses();
        Stats::add(&stats.cache_hits, hits - hot.cache_marks.0);
        Stats::add(&stats.cache_misses, misses - hot.cache_marks.1);
        hot.cache_marks = (hits, misses);

        let mut sender = Sender::new(
            handle,
            &cfg.desync,
            max_outputs_per_packet(cfg),
            stats,
            &mut hot.send_buf,
            &mut hot.send_addr,
            &mut hot.scratch,
        );

        // Быстрый путь: менять ничего не нужно — возвращаем прямо из буфера приёма.
        if !modified && parsed == count {
            return sender.pass_through(buf, addr);
        }

        // Медленный путь: собираем изменённую пачку отправки.
        let mut first = 0;
        for i in 0..parsed {
            let bytes = &buf[start_of(i, ends)..ends[i]];
            let need = sender.output_size(actions[i], bytes);
            if !sender.is_empty() && sender.must_flush_before(need) {
                // Пачка отправки заполнена: отправляем её, не разрывая пакет.
                sender.flush((
                    &buf[start_of(first, ends)..start_of(i, ends)],
                    &addr[first..i],
                ))?;
                first = i;
            }
            sender.emit(actions[i], bytes, &addr[i])?;
        }
        sender.flush((&buf[start_of(first, ends)..offset], &addr[first..parsed]))?;
        // Хвост, который не разобрался, возвращаем как есть.
        if parsed < count {
            return sender.pass_through(&buf[offset..], &addr[parsed..]);
        }
        Ok(())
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

impl SendBatch<'_> {
    /// Кладёт пакет в конец пачки.
    ///
    /// Вызывающий следит, чтобы всему выводу одного пакета было место заранее;
    /// внутренняя отправка здесь — лишь страховка от разрыва пакета.
    fn push(&mut self, handle: &Handle, bytes: &[u8], addr: &Address) -> Result<(), Error> {
        if self.len + bytes.len() > self.buf.len() || self.count == self.addr.len() {
            self.send(handle)?;
        }
        // Не влезает даже в пустой буфер — отправляем напрямую, не копируя.
        if bytes.len() > self.buf.len() {
            return handle.send_ex(bytes, std::slice::from_ref(addr));
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.addr[self.count] = *addr;
        self.len += bytes.len();
        self.count += 1;
        Ok(())
    }

    fn send(&mut self, handle: &Handle) -> Result<(), Error> {
        if self.count == 0 {
            return Ok(());
        }
        let result = handle.send_ex(&self.buf[..self.len], &self.addr[..self.count]);
        self.len = 0;
        self.count = 0;
        result
    }
}

/// Отправка для одной принятой пачки: следит, что и чем возвращать в ядро.
struct Sender<'a> {
    handle: &'a Handle,
    desync: &'a DesyncConfig,
    max_outputs: usize,
    stats: &'a Stats,
    out: SendBatch<'a>,
    scratch: &'a mut [u8],
    send_failures: u32,
}

impl<'a> Sender<'a> {
    fn new(
        handle: &'a Handle,
        desync: &'a DesyncConfig,
        max_outputs: usize,
        stats: &'a Stats,
        send_buf: &'a mut [u8],
        send_addr: &'a mut [Address],
        scratch: &'a mut [u8],
    ) -> Self {
        Self {
            handle,
            desync,
            max_outputs,
            stats,
            out: SendBatch {
                buf: send_buf,
                addr: send_addr,
                len: 0,
                count: 0,
            },
            scratch,
            send_failures: 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.out.count == 0
    }

    /// Нужно ли отправить накопленное, прежде чем писать вывод пакета размером `need`.
    fn must_flush_before(&self, need: usize) -> bool {
        let bytes = self.out.buf.len() - self.out.len < need;
        // Ядро принимает не больше BATCH_MAX адресов за вызов.
        let packets = self.out.count + self.max_outputs > BATCH_MAX;
        bytes || packets
    }

    /// Возвращает пакеты в ядро как есть.
    fn pass_through(&mut self, packets: &[u8], addr: &[Address]) -> Result<(), Error> {
        debug_assert!(self.is_empty());
        Stats::add(&self.stats.sent, addr.len() as u64);
        match self.handle.send_ex(packets, addr) {
            Ok(()) => {
                self.send_failures = 0;
                Ok(())
            }
            // Ядро отбросило пакет с исчерпанным TTL; остальные из пачки отправлены.
            Err(error) if error.is_ttl_expired() => Ok(()),
            Err(error) => {
                Stats::add(&self.stats.dropped, addr.len() as u64);
                Stats::add(&self.stats.errors, 1);
                self.send_failures += 1;
                // Если возврат не работает, теряется каждый перехваченный пакет.
                if self.send_failures >= MAX_SEND_FAILURES {
                    Err(error)
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Сколько байт займёт вывод для пакета в худшем случае: фейки, части
    /// разреза с перекрытием, повторённые в каждой копии заголовки.
    fn output_size(&self, action: Action, pkt_bytes: &[u8]) -> usize {
        let Action::Desync { quic } = action else {
            return pkt_bytes.len();
        };
        let Some(header) = Packet::parse(pkt_bytes).map(|pkt| pkt.payload) else {
            return pkt_bytes.len();
        };
        let payload = pkt_bytes.len() - header;
        let d = self.desync;
        let fakes = usize::from(d.fake_repeats);
        let fakes_bytes = if d.fake_blobs.is_empty() {
            let cut = if d.fake_len == 0 {
                payload
            } else {
                d.fake_len.min(payload)
            };
            fakes * (header + cut)
        } else {
            fakes
                * d.fake_blobs
                    .iter()
                    .map(|blob| header + blob.len())
                    .sum::<usize>()
        };
        let real = if !quic && !d.split_positions.is_empty() {
            // Каждая часть повторяет заголовки; первая несёт ещё перекрытие.
            (d.split_positions.len() + 1) * header + d.split_overlap.len() + payload
        } else {
            pkt_bytes.len()
        };
        fakes_bytes + real
    }

    /// Пишет в пачку отправки всё, что нужно для пакета: фейки, разрез, сам пакет.
    fn emit(&mut self, action: Action, pkt_bytes: &[u8], addr: &Address) -> Result<(), Error> {
        let Some(pkt) = Packet::parse(pkt_bytes) else {
            return self.out.push(self.handle, pkt_bytes, addr);
        };
        let Action::Desync { quic } = action else {
            return self.out.push(self.handle, pkt_bytes, addr);
        };
        let d = self.desync;
        // Счётчик сгенерированных пакетов серии: по нему назначается ip_id.
        let mut generated = 0u32;

        let fakes = usize::from(d.fake_repeats);
        if fakes > 0 {
            // Дурение по таймштампу — только для TCP и только при опции Timestamps.
            if quic || desync::fakes_possible(d, &pkt) {
                for blob in desync::fake_sources(d) {
                    for _ in 0..fakes {
                        let ip_id = desync::generated_ip_id(d.ip_id, &pkt, generated);
                        self.push_copy(&pkt, desync::fake(&pkt, d, blob, ip_id), addr)?;
                        Stats::add(&self.stats.fakes, 1);
                        generated += 1;
                    }
                }
            } else {
                Stats::add(&self.stats.fakes_skipped, 1);
            }
        }

        if !quic {
            let mut parts = [desync::Rewrite::default(); MAX_SPLIT_PARTS];
            if let Some(count) = desync::multisplit(&pkt, d, &mut parts) {
                for part in &mut parts[..count] {
                    part.ip_id = desync::generated_ip_id(d.ip_id, &pkt, generated);
                    self.push_copy(&pkt, *part, addr)?;
                    generated += 1;
                }
                Stats::add(&self.stats.splits, 1);
                return Ok(());
            }
        }
        self.out.push(self.handle, pkt_bytes, addr)
    }

    /// Пишет изменённую копию пакета через промежуточный буфер.
    fn push_copy(
        &mut self,
        pkt: &Packet<'_>,
        rewrite: desync::Rewrite<'_>,
        addr: &Address,
    ) -> Result<(), Error> {
        let Some(result) = desync::rewrite(pkt, self.scratch, rewrite) else {
            // Буфера не хватило — возвращаем оригинал: связь важнее воздействия.
            Stats::add(&self.stats.errors, 1);
            return self.out.push(self.handle, pkt.buf, addr);
        };
        let mut copy_addr = *addr;
        copy_addr.mark_checksums(&result.checksums);
        self.out
            .push(self.handle, &self.scratch[..result.len], &copy_addr)
    }

    /// Отправляет накопленную пачку. Если ядро её не приняло, возвращает оригиналы
    /// из `fallback` — без воздействия, зато без разрыва трафика.
    fn flush(&mut self, fallback: (&[u8], &[Address])) -> Result<(), Error> {
        let count = self.out.count as u64;
        match self.out.send(self.handle) {
            Ok(()) => {
                Stats::add(&self.stats.sent, count);
                self.send_failures = 0;
                Ok(())
            }
            // Ядро отбросило пакет с исчерпанным TTL; остальные из пачки отправлены.
            Err(error) if error.is_ttl_expired() => {
                Stats::add(&self.stats.sent, count);
                Ok(())
            }
            Err(error) => {
                Stats::add(&self.stats.errors, 1);
                self.send_failures += 1;
                self.pass_through(fallback.0, fallback.1).map_err(|_| error)
            }
        }
    }
}
