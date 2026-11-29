//! Процессорное время движка — вторая из двух величин замера скорости (первая —
//! сколько пакетов в секунду попадает в движок): время процесса по данным
//! системы, пользовательское и системное вместе, на отрезке времени.
//!
//! Нагрузка движка — не в вычислениях, а в переносе каждого пакета между ядром
//! и программой, поэтому время приводится к пакету: наносекунд на пакет.

use std::fmt;
use std::time::Duration;

/// Показание процессорного времени процесса.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    pub user_ms: u64,
    pub kernel_ms: u64,
}

impl Sample {
    /// Процессорное время от `earlier` до этого показания, наносекунды.
    pub fn nanos_since(self, earlier: Self) -> u64 {
        (self.user_ms.saturating_sub(earlier.user_ms)
            + self.kernel_ms.saturating_sub(earlier.kernel_ms))
            * 1_000_000
    }
}

/// Расход на отрезке времени.
#[derive(Clone, Copy, Debug)]
pub struct Spend {
    /// Процессорное время, наносекунды.
    pub cpu_ns: u64,
    /// Доля одного ядра: 0,25 — четверть ядра.
    pub core_share: f64,
    /// Наносекунд на пакет; `None` — пакетов не было.
    pub ns_per_packet: Option<f64>,
}

impl Spend {
    /// Расход между показаниями `earlier` и `later` за время `wall` на `packets` пакетов.
    pub fn between(earlier: Sample, later: Sample, wall: Duration, packets: u64) -> Self {
        let cpu_ns = later.nanos_since(earlier);
        Self {
            cpu_ns,
            core_share: cpu_ns as f64 / wall.as_nanos().max(1) as f64,
            ns_per_packet: (packets > 0).then(|| cpu_ns as f64 / packets as f64),
        }
    }

    /// То же без показаний системы: расход неизвестен.
    pub fn unknown() -> Self {
        Self {
            cpu_ns: 0,
            core_share: 0.0,
            ns_per_packet: None,
        }
    }

    pub fn is_measured(&self) -> bool {
        self.cpu_ns > 0 || self.core_share > 0.0
    }
}

impl fmt::Display for Spend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:.2} с процессорного времени, {:.1}% одного ядра",
            self.cpu_ns as f64 / 1e9,
            100.0 * self.core_share
        )?;
        match self.ns_per_packet {
            Some(ns) if ns >= 1_000.0 => write!(f, ", {:.1} мкс на пакет", ns / 1_000.0),
            Some(ns) => write!(f, ", {:.0} нс на пакет", ns),
            None => Ok(()),
        }
    }
}

/// Файловое время Windows: 100-наносекундные интервалы с 1601 года.
#[repr(C)]
struct FileTime {
    low: u32,
    high: u32,
}

fn milliseconds(time: &FileTime) -> u64 {
    ((u64::from(time.high) << 32) | u64::from(time.low)) / 10_000
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> *mut core::ffi::c_void;
    fn GetProcessTimes(
        process: *mut core::ffi::c_void,
        creation: *mut FileTime,
        exit: *mut FileTime,
        kernel: *mut FileTime,
        user: *mut FileTime,
    ) -> i32;
}

/// Процессорное время процесса сейчас: пользовательское и системное.
/// `None` — система не дала (не Windows или отказ `GetProcessTimes`).
pub fn sample() -> Option<Sample> {
    #[cfg(not(windows))]
    {
        None
    }
    #[cfg(windows)]
    {
        // SAFETY: псевдоуказатель текущего процесса валиден до закрытия процесса;
        // каждый выходной параметр — отдельная структура нужного размера.
        let (mut kernel, mut user) = (FileTime { low: 0, high: 0 }, FileTime { low: 0, high: 0 });
        let ok = unsafe {
            GetProcessTimes(
                GetCurrentProcess(),
                &mut FileTime { low: 0, high: 0 },
                &mut FileTime { low: 0, high: 0 },
                &mut kernel,
                &mut user,
            )
        };
        (ok != 0).then(|| Sample {
            user_ms: milliseconds(&user),
            kernel_ms: milliseconds(&kernel),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(user_ms: u64, kernel_ms: u64) -> Sample {
        Sample { user_ms, kernel_ms }
    }

    #[test]
    fn spend_is_counted_per_packet_and_per_core() {
        let earlier = at(1500, 500);
        let later = at(1600, 700);
        assert_eq!(later.nanos_since(earlier), 300_000_000);
        // Показания не убывают: разница с более поздним гасится нулём.
        assert_eq!(earlier.nanos_since(later), 0);
        let spend = Spend::between(earlier, later, Duration::from_secs(2), 3_000);
        assert_eq!(spend.cpu_ns, 300_000_000);
        assert!((spend.core_share - 0.15).abs() < 1e-12);
        assert_eq!(spend.ns_per_packet, Some(100_000.0));
        assert_eq!(
            spend.to_string(),
            "0.30 с процессорного времени, 15.0% одного ядра, 100.0 мкс на пакет"
        );
        // Без пакетов цены пакета нет; малые числа — в наносекундах.
        let idle = Spend::between(earlier, later, Duration::from_secs(2), 0);
        assert_eq!(idle.ns_per_packet, None);
        assert_eq!(
            idle.to_string(),
            "0.30 с процессорного времени, 15.0% одного ядра"
        );
        let quick = Spend::between(at(0, 0), at(0, 1), Duration::from_secs(1), 5_000);
        assert_eq!(
            quick.to_string(),
            "0.00 с процессорного времени, 0.1% одного ядра, 200 нс на пакет"
        );
        assert!(!Spend::unknown().is_measured());
    }

    #[test]
    fn system_gives_the_process_time() {
        let first = sample();
        if let (Some(first), Some(second)) = (first, sample()) {
            assert!(second.nanos_since(first) < 60_000_000_000);
        }
    }
}
