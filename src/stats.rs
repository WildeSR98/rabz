//! Счётчики воркера.
//!
//! Каждый счётчик пишет только поток своего воркера и читается из другого
//! потока лишь для отчёта, поэтому хватает слабого порядка.

use std::sync::atomic::{AtomicU64, Ordering};

/// Счётчики одного воркера.
#[derive(Debug, Default)]
pub struct Stats {
    /// Принятые пачки.
    pub batches: AtomicU64,
    /// Принятые пакеты.
    pub recv: AtomicU64,
    /// Отправленные пакеты, включая фейки и части разреза.
    pub sent: AtomicU64,
    /// Отправленные фейки.
    pub fakes: AtomicU64,
    /// Разрезанные TCP-сегменты.
    pub splits: AtomicU64,
    /// Потерянные пакеты: не отправлены обратно в ядро.
    pub dropped: AtomicU64,
    /// Ошибки вызовов WinDivert.
    pub errors: AtomicU64,
    /// Попадания в локальный кэш вердиктов.
    pub cache_hits: AtomicU64,
    /// Промахи локального кэша вердиктов.
    pub cache_misses: AtomicU64,
    /// Запросы, по которым фейки не отправлены: дурение по таймштампу
    /// требует опции Timestamps, а в сегменте её нет.
    pub fakes_skipped: AtomicU64,
}

impl Stats {
    /// Прибавляет `n` к счётчику.
    pub fn add(counter: &AtomicU64, n: u64) {
        counter.fetch_add(n, Ordering::Relaxed);
    }

    /// Снимок счётчиков на текущий момент.
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            batches: self.batches.load(Ordering::Relaxed),
            recv: self.recv.load(Ordering::Relaxed),
            sent: self.sent.load(Ordering::Relaxed),
            fakes: self.fakes.load(Ordering::Relaxed),
            splits: self.splits.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            fakes_skipped: self.fakes_skipped.load(Ordering::Relaxed),
        }
    }
}

/// Снимок счётчиков воркера.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatsSnapshot {
    pub batches: u64,
    pub recv: u64,
    pub sent: u64,
    pub fakes: u64,
    pub splits: u64,
    pub dropped: u64,
    pub errors: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub fakes_skipped: u64,
}

impl StatsSnapshot {
    /// Складывает счётчики двух снимков.
    pub fn plus(self, other: Self) -> Self {
        Self {
            batches: self.batches + other.batches,
            recv: self.recv + other.recv,
            sent: self.sent + other.sent,
            fakes: self.fakes + other.fakes,
            splits: self.splits + other.splits,
            dropped: self.dropped + other.dropped,
            errors: self.errors + other.errors,
            cache_hits: self.cache_hits + other.cache_hits,
            cache_misses: self.cache_misses + other.cache_misses,
            fakes_skipped: self.fakes_skipped + other.fakes_skipped,
        }
    }
}
