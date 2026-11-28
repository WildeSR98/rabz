//! Счётчики детектора: серия неудач по имени хоста.
//!
//! Правила — из словаря проекта: серия — три неудачи подряд, каждая не позже
//! чем через 60 секунд после предыдущей; успех или более долгая пауза сбрасывают
//! счёт. После серии имя хоста попадает в автолист.

use crate::flow::HOST_MAX;
use crate::fx::FxHasher;
use crate::strategy::DetectorConfig;
use std::hash::Hasher;

/// Счётчики неудач по именам хоста; таблица с прямым отображением.
pub struct FailSeries {
    slots: Vec<Slot>,
    mask: u32,
    config: DetectorConfig,
}

#[derive(Clone, Copy)]
struct Slot {
    host: [u8; HOST_MAX],
    len: u8,
    count: u8,
    last_ms: u64,
}

impl FailSeries {
    /// Таблица на `2^bits` ячеек.
    pub fn new(bits: u8, config: DetectorConfig) -> Self {
        let slots = 1usize << bits.clamp(4, 12);
        Self {
            slots: vec![Slot::EMPTY; slots],
            mask: (slots - 1) as u32,
            config,
        }
    }

    /// Поток с этим хостом потерпел неудачу. `true` — серия завершена, хост
    /// пора внести в автолист.
    pub fn failure(&mut self, host: &[u8], now_ms: u64) -> bool {
        let Some(len) = u8::try_from(host.len())
            .ok()
            .filter(|&len| len as usize <= HOST_MAX)
        else {
            return false;
        };
        let index = (hash(host) as u32 & self.mask) as usize;
        let slot = &mut self.slots[index];
        if slot.len != len || slot.host[..len as usize] != host[..] {
            // Другой хост в той же ячейке: начинаем его серию с нуля.
            slot.host[..len as usize].copy_from_slice(host);
            slot.len = len;
            slot.count = 0;
        }
        // Пауза дольше окна означает, что серия прервалась.
        if slot.count > 0 && now_ms.saturating_sub(slot.last_ms) > self.config.fail_window_ms {
            slot.count = 0;
        }
        slot.count = slot.count.saturating_add(1);
        slot.last_ms = now_ms;
        if slot.count >= self.config.fail_threshold {
            slot.count = 0;
            slot.len = 0;
            return true;
        }
        false
    }

    /// Поток с этим хостом прошёл успешно: серия сбрасывается.
    pub fn success(&mut self, host: &[u8]) {
        let index = (hash(host) as u32 & self.mask) as usize;
        let slot = &mut self.slots[index];
        if slot.host[..slot.len as usize] == host[..] {
            slot.count = 0;
        }
    }
}

impl Slot {
    const EMPTY: Self = Self {
        host: [0; HOST_MAX],
        len: 0,
        count: 0,
        last_ms: 0,
    };
}

fn hash(host: &[u8]) -> u64 {
    let mut hasher = FxHasher::default();
    hasher.write(host);
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn series() -> FailSeries {
        FailSeries::new(8, DetectorConfig::default())
    }

    #[test]
    fn three_failures_in_a_row_complete_the_series() {
        let mut s = series();
        assert!(!s.failure(b"example.com", 0));
        assert!(!s.failure(b"example.com", 10_000));
        assert!(s.failure(b"example.com", 20_000));
        // Серия завершена — счётчик обнулён.
        assert!(!s.failure(b"example.com", 21_000));
    }

    #[test]
    fn long_pause_resets_the_series() {
        let mut s = series();
        assert!(!s.failure(b"example.com", 0));
        assert!(!s.failure(b"example.com", 59_999));
        // Пауза дольше минуты: серия начинается заново.
        assert!(!s.failure(b"example.com", 59_999 + 60_001));
        assert!(!s.failure(b"example.com", 59_999 + 60_002));
        assert!(s.failure(b"example.com", 59_999 + 60_003));
    }

    #[test]
    fn success_resets_the_series() {
        let mut s = series();
        assert!(!s.failure(b"example.com", 0));
        assert!(!s.failure(b"example.com", 1000));
        s.success(b"example.com");
        assert!(!s.failure(b"example.com", 2000));
        assert!(!s.failure(b"example.com", 3000));
        assert!(s.failure(b"example.com", 4000));
    }

    #[test]
    fn different_hosts_do_not_mix() {
        let mut s = series();
        assert!(!s.failure(b"a.example.com", 0));
        assert!(!s.failure(b"b.example.net", 1));
        assert!(!s.failure(b"a.example.com", 2));
        assert!(s.failure(b"a.example.com", 3));
        assert!(!s.failure(b"b.example.net", 4));
    }

    #[test]
    fn too_long_host_is_ignored() {
        let mut s = series();
        let long = vec![b'a'; HOST_MAX + 1];
        assert!(!s.failure(&long, 0));
    }

    #[test]
    fn threshold_from_config_is_used() {
        let mut s = FailSeries::new(
            8,
            DetectorConfig {
                fail_threshold: 1,
                ..DetectorConfig::default()
            },
        );
        assert!(s.failure(b"example.com", 0));
    }
}
