//! Счётчики воркера.
//!
//! Каждый счётчик пишет только поток своего воркера и читается из другого
//! потока лишь для отчёта, поэтому хватает слабого порядка.

use std::sync::atomic::{AtomicU64, Ordering};

/// Счётчики одного воркера.
#[derive(Debug)]
pub struct Stats {
    /// Принятые пачки.
    pub batches: AtomicU64,
    /// Принятые исходящие пакеты.
    pub recv: AtomicU64,
    /// Принятые входящие пакеты: для детектора и правок окна.
    pub inbound: AtomicU64,
    /// Отправленные пакеты, включая фейки и части разреза.
    pub sent: AtomicU64,
    /// Отправленные фейки.
    pub fakes: AtomicU64,
    /// Разрезанные TCP-сегменты.
    pub splits: AtomicU64,
    /// Подставные сбросы первого ClientHello (`wssize-first-retry`).
    pub resets: AtomicU64,
    /// Потерянные пакеты: не отправлены обратно в ядро.
    pub dropped: AtomicU64,
    /// Ошибки вызовов WinDivert.
    pub errors: AtomicU64,
    /// Запросы, по которым фейки не отправлены: дурение по таймштампу
    /// требует опции Timestamps, а в сегменте её нет.
    pub fakes_skipped: AtomicU64,
    /// Задержанные ради сборки пакеты.
    pub held: AtomicU64,
    /// Запросы, собранные из частей и отправленные с воздействием.
    pub assembled: AtomicU64,
    /// Задержанные пакеты, отпущенные без сборки: продолжление не пришло.
    pub expired: AtomicU64,
    /// Неудачи потоков, отмеченные детектором.
    pub failures: AtomicU64,
    /// Имена хоста, внесённые в автолист.
    pub autolist: AtomicU64,
    /// Сколько пакетов получили воздействие каждого профиля. Повтор запроса
    /// клиентом считается отдельно: воздействие получает и он, как в zapret.
    pub profile_hits: Box<[AtomicU64]>,
}

impl Stats {
    /// Счётчики под стратегию с `profiles` профилями.
    pub fn new(profiles: usize) -> Self {
        Self {
            batches: AtomicU64::new(0),
            recv: AtomicU64::new(0),
            inbound: AtomicU64::new(0),
            sent: AtomicU64::new(0),
            fakes: AtomicU64::new(0),
            splits: AtomicU64::new(0),
            resets: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            fakes_skipped: AtomicU64::new(0),
            held: AtomicU64::new(0),
            assembled: AtomicU64::new(0),
            expired: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            autolist: AtomicU64::new(0),
            profile_hits: (0..profiles).map(|_| AtomicU64::new(0)).collect(),
        }
    }

    /// Прибавляет `n` к счётчику.
    pub fn add(counter: &AtomicU64, n: u64) {
        counter.fetch_add(n, Ordering::Relaxed);
    }

    /// Снимок счётчиков на текущий момент.
    pub fn snapshot(&self) -> StatsSnapshot {
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        StatsSnapshot {
            batches: load(&self.batches),
            recv: load(&self.recv),
            inbound: load(&self.inbound),
            sent: load(&self.sent),
            fakes: load(&self.fakes),
            splits: load(&self.splits),
            resets: load(&self.resets),
            dropped: load(&self.dropped),
            errors: load(&self.errors),
            fakes_skipped: load(&self.fakes_skipped),
            held: load(&self.held),
            assembled: load(&self.assembled),
            expired: load(&self.expired),
            failures: load(&self.failures),
            autolist: load(&self.autolist),
            profile_hits: self.profile_hits.iter().map(load).collect(),
        }
    }
}

/// Снимок счётчиков воркера.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StatsSnapshot {
    pub batches: u64,
    pub recv: u64,
    pub inbound: u64,
    pub sent: u64,
    pub fakes: u64,
    pub splits: u64,
    pub resets: u64,
    pub dropped: u64,
    pub errors: u64,
    pub fakes_skipped: u64,
    pub held: u64,
    pub assembled: u64,
    pub expired: u64,
    pub failures: u64,
    pub autolist: u64,
    /// Сколько пакетов получили воздействие каждого профиля.
    pub profile_hits: Vec<u64>,
}

impl StatsSnapshot {
    /// Складывает счётчики двух снимков.
    pub fn plus(self, other: Self) -> Self {
        Self {
            batches: self.batches + other.batches,
            recv: self.recv + other.recv,
            inbound: self.inbound + other.inbound,
            sent: self.sent + other.sent,
            fakes: self.fakes + other.fakes,
            splits: self.splits + other.splits,
            resets: self.resets + other.resets,
            dropped: self.dropped + other.dropped,
            errors: self.errors + other.errors,
            fakes_skipped: self.fakes_skipped + other.fakes_skipped,
            held: self.held + other.held,
            assembled: self.assembled + other.assembled,
            expired: self.expired + other.expired,
            failures: self.failures + other.failures,
            autolist: self.autolist + other.autolist,
            // Пустой снимок (начало суммы) не знает числа профилей: берём чужой список целиком.
            profile_hits: if self.profile_hits.is_empty() {
                other.profile_hits
            } else {
                self.profile_hits
                    .iter()
                    .zip(other.profile_hits)
                    .map(|(a, b)| a + b)
                    .collect()
            },
        }
    }

    /// Разность двух снимков: `self` позже `before`.
    pub fn minus(self, before: &Self) -> Self {
        Self {
            batches: self.batches.saturating_sub(before.batches),
            recv: self.recv.saturating_sub(before.recv),
            inbound: self.inbound.saturating_sub(before.inbound),
            sent: self.sent.saturating_sub(before.sent),
            fakes: self.fakes.saturating_sub(before.fakes),
            splits: self.splits.saturating_sub(before.splits),
            resets: self.resets.saturating_sub(before.resets),
            dropped: self.dropped.saturating_sub(before.dropped),
            errors: self.errors.saturating_sub(before.errors),
            fakes_skipped: self.fakes_skipped.saturating_sub(before.fakes_skipped),
            held: self.held.saturating_sub(before.held),
            assembled: self.assembled.saturating_sub(before.assembled),
            expired: self.expired.saturating_sub(before.expired),
            failures: self.failures.saturating_sub(before.failures),
            autolist: self.autolist.saturating_sub(before.autolist),
            profile_hits: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshots_add_up() {
        let a = StatsSnapshot {
            recv: 3,
            profile_hits: vec![1, 2],
            ..StatsSnapshot::default()
        };
        let b = StatsSnapshot {
            recv: 4,
            inbound: 1,
            profile_hits: vec![5, 0],
            ..StatsSnapshot::default()
        };
        let sum = a.plus(b);
        assert_eq!(sum.recv, 7);
        assert_eq!(sum.inbound, 1);
        assert_eq!(sum.profile_hits, [6, 2]);
        let stats = Stats::new(2);
        Stats::add(&stats.profile_hits[1], 9);
        assert_eq!(stats.snapshot().profile_hits, [0, 9]);
    }

    #[test]
    fn sum_over_workers_keeps_profile_counters() {
        // Как в отчёте движка: сумма начинается с пустого снимка.
        let first = Stats::new(3);
        Stats::add(&first.profile_hits[0], 4);
        let second = Stats::new(3);
        Stats::add(&second.profile_hits[0], 1);
        Stats::add(&second.profile_hits[2], 2);
        let total = [first.snapshot(), second.snapshot()]
            .into_iter()
            .fold(StatsSnapshot::default(), |sum, worker| sum.plus(worker));
        assert_eq!(total.profile_hits, [5, 0, 2]);
    }
}
