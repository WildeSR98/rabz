//! Воркер: поток с собственным хендлом WinDivert и циклом
//! «принял пачку — решил — отправил пачку».
//!
//! Всё состояние воркера — буферы, кэш вердиктов, счётчики — принадлежит одному
//! потоку и выделяется один раз до входа в цикл. В цикле нет ни аллокаций, ни
//! блокировок: пакеты, которые не нужно менять, возвращаются в ядро прямо из
//! буфера приёма, без копирования.

use crate::config::{BATCH_MAX, Config, FakeConfig, MAX_REPEATS};
use crate::decide::{Action, Decider};
use crate::desync;
use crate::lists::Lists;
use crate::packet::{self, Packet};
use crate::stats::Stats;
use crate::windivert::{Address, Error, Handle, MTU_MAX, Received};

/// Бюджет на типичный пакет при расчёте размеров буферов; более крупные пакеты
/// просто отправляются раньше.
const PACKET_CELL: usize = 1600;

/// Максимум пакетов, которые может породить один входящий: фейки и две части разреза.
const MAX_OUTPUTS_PER_PACKET: usize = MAX_REPEATS as usize + 2;

/// Столько ошибок приёма подряд считаем неисправимыми.
const MAX_RECV_ERRORS: u32 = 64;
/// Столько неудач возврата подряд считаем неисправимыми.
const MAX_SEND_FAILURES: u32 = 8;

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
        let per_packet = 2 + usize::from(cfg.fake.repeats);
        // Меньше MTU_MAX буфер делать нельзя: пакет, не влезший в буфер, теряется.
        let recv_len = MTU_MAX.max(batch * PACKET_CELL);
        // Пачка отправки вмещает весь вывод любого одного пакета, поэтому
        // отправка никогда не разрывается посреди пакета.
        let send_len = (per_packet * MTU_MAX).max(batch * per_packet * PACKET_CELL);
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
                scratch: vec![0; MTU_MAX].into_boxed_slice(),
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
            &cfg.fake,
            cfg.split_pos,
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
    fake: &'a FakeConfig,
    split_pos: usize,
    stats: &'a Stats,
    out: SendBatch<'a>,
    scratch: &'a mut [u8],
    send_failures: u32,
}

impl<'a> Sender<'a> {
    fn new(
        handle: &'a Handle,
        fake: &'a FakeConfig,
        split_pos: usize,
        stats: &'a Stats,
        send_buf: &'a mut [u8],
        send_addr: &'a mut [Address],
        scratch: &'a mut [u8],
    ) -> Self {
        Self {
            handle,
            fake,
            split_pos,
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
        let packets = self.out.count + MAX_OUTPUTS_PER_PACKET > BATCH_MAX;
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

    /// Сколько байт займёт вывод для пакета в худшем случае: фейки, обе части
    /// разреза и повторённые в каждой копии заголовки.
    fn output_size(&self, action: Action, pkt_bytes: &[u8]) -> usize {
        let Action::Desync { quic } = action else {
            return pkt_bytes.len();
        };
        let Some(header) = Packet::parse(pkt_bytes).map(|pkt| pkt.payload) else {
            return pkt_bytes.len();
        };
        let payload = pkt_bytes.len() - header;
        let cut = if self.fake.payload_len == 0 {
            payload
        } else {
            self.fake.payload_len.min(payload)
        };
        let fake_len = header + cut;
        let real = if !quic && self.split_pos > 0 && self.split_pos < payload {
            // Разрез повторяет заголовки во второй части.
            pkt_bytes.len() + header
        } else {
            pkt_bytes.len()
        };
        usize::from(self.fake.repeats) * fake_len + real
    }

    /// Пишет в пачку отправки всё, что нужно для пакета: фейки, разрез, сам пакет.
    fn emit(&mut self, action: Action, pkt_bytes: &[u8], addr: &Address) -> Result<(), Error> {
        let Some(pkt) = Packet::parse(pkt_bytes) else {
            return self.out.push(self.handle, pkt_bytes, addr);
        };
        if let Action::Desync { quic } = action {
            let fake = if quic {
                desync::fake_udp(&pkt, self.fake)
            } else {
                desync::fake_tcp(&pkt, self.fake)
            };
            if let Some(rewrite) = fake {
                for _ in 0..self.fake.repeats {
                    self.push_copy(&pkt, rewrite, addr)?;
                    Stats::add(&self.stats.fakes, 1);
                }
            }
            if !quic && self.split_pos > 0 {
                let split = (
                    desync::split_first(&pkt, self.split_pos),
                    desync::split_second(&pkt, self.split_pos),
                );
                if let (Some(first), Some(second)) = split {
                    self.push_copy(&pkt, first, addr)?;
                    self.push_copy(&pkt, second, addr)?;
                    Stats::add(&self.stats.splits, 1);
                    return Ok(());
                }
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
