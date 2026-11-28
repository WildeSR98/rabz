//! Настройки движка: порты, шардирование, очереди, воздействия.

/// Максимальный размер пачки приёма и отправки (`WINDIVERT_BATCH_MAX`).
pub const BATCH_MAX: usize = 255;

/// Больше шардов не заводим — как в образце `passthru` из набора WinDivert.
pub const MAX_SHARDS: usize = 64;

/// Потолок числа фейков на пакет: размер буферов отправки растёт вместе с ним.
pub const MAX_REPEATS: u8 = 16;

/// Параметры очереди одного хендла в ядре.
///
/// Границы значений — из `windivert.h`; очередь занимает память только тогда,
/// когда пакеты реально копятся.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueConfig {
    /// Сколько пакетов может ждать в очереди; от 32 до 16 384.
    pub length: u32,
    /// Сколько миллисекунд пакет может ждать, прежде чем ядро его отбросит; от 100 до 16 000.
    pub time_ms: u32,
    /// Сколько байт могут занять ждущие пакеты; от 65 535 до 33 554 432.
    pub size_bytes: u32,
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            length: 16_384,
            time_ms: 2000,
            size_bytes: 33_554_432,
        }
    }
}

impl QueueConfig {
    pub const LENGTH_MIN: u32 = 32;
    pub const LENGTH_MAX: u32 = 16_384;
    pub const TIME_MIN: u32 = 100;
    pub const TIME_MAX: u32 = 16_000;
    pub const SIZE_MIN: u32 = 65_535;
    pub const SIZE_MAX: u32 = 33_554_432;
}

/// Параметры фейка — копии пакета, которая доходит до DPI, но исчезает раньше сервера.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FakeConfig {
    /// TTL фейка IPv4.
    pub ttl_v4: u8,
    /// Hop Limit фейка IPv6.
    pub ttl_v6: u8,
    /// Сколько фейков отправить перед настоящим пакетом; 0 — не отправлять.
    pub repeats: u8,
    /// Сдвиг номера последовательности фейка; 0 — без сдвига.
    pub tcp_seq_offset: u32,
    /// Сколько байт нагрузки нести фейку; 0 — всю.
    pub payload_len: usize,
}

impl Default for FakeConfig {
    fn default() -> Self {
        Self {
            ttl_v4: 7,
            ttl_v6: 7,
            repeats: 1,
            tcp_seq_offset: 0,
            payload_len: 0,
        }
    }
}

/// Настройки движка.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Число шардов; `None` — по числу логических процессоров.
    pub shards: Option<usize>,
    /// Порты назначения TCP, трафик на которые перехватывается.
    pub tcp_ports: Vec<u16>,
    /// Порты назначения UDP, трафик на которые перехватывается.
    pub udp_ports: Vec<u16>,
    /// Перехватывать только сегменты, начинающиеся с записи рукопожатия TLS.
    pub tls_record_only: bool,
    /// Применять воздействие к TCP-сегментам, чей адрес назначения есть в ипсете.
    pub tcp_ipset: bool,
    /// Применять воздействие к датаграммам QUIC Initial, чей адрес назначения есть в ипсете.
    pub udp_ipset: bool,
    /// Максимальный размер пачки приёма и отправки.
    pub batch: usize,
    pub queue: QueueConfig,
    pub fake: FakeConfig,
    /// Позиция разреза: сколько байт нагрузки уходит в первый сегмент; 0 — без разреза.
    pub split_pos: usize,
    /// Логарифм числа ячеек кэша вердиктов у каждого воркера.
    pub cache_bits: u8,
    /// Приоритет хендлов WinDivert: меньшие числа забирают пакет раньше.
    pub priority: i16,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            shards: None,
            tcp_ports: vec![443],
            udp_ports: vec![443],
            tls_record_only: false,
            tcp_ipset: false,
            udp_ipset: true,
            batch: 32,
            queue: QueueConfig::default(),
            fake: FakeConfig::default(),
            split_pos: 0,
            cache_bits: 12,
            priority: 0,
        }
    }
}

impl Config {
    /// Проверяет настройки; `Err` — сообщение о первой найденной ошибке.
    pub fn validate(&self) -> Result<(), String> {
        if self.tcp_ports.is_empty() && self.udp_ports.is_empty() {
            return Err("не задано ни одного порта: перехватывать нечего".to_owned());
        }
        if let Some(shards) = self.shards {
            if !(1..=MAX_SHARDS).contains(&shards) {
                return Err(format!(
                    "число шардов {shards} вне диапазона 1..={MAX_SHARDS}"
                ));
            }
        }
        if !(1..=BATCH_MAX).contains(&self.batch) {
            return Err(format!(
                "размер пачки {} вне диапазона 1..={BATCH_MAX}",
                self.batch
            ));
        }
        let q = &self.queue;
        if !(QueueConfig::LENGTH_MIN..=QueueConfig::LENGTH_MAX).contains(&q.length) {
            return Err(format!("длина очереди {} вне диапазона драйвера", q.length));
        }
        if !(QueueConfig::TIME_MIN..=QueueConfig::TIME_MAX).contains(&q.time_ms) {
            return Err(format!(
                "время очереди {} мс вне диапазона драйвера",
                q.time_ms
            ));
        }
        if !(QueueConfig::SIZE_MIN..=QueueConfig::SIZE_MAX).contains(&q.size_bytes) {
            return Err(format!(
                "размер очереди {} байт вне диапазона драйвера",
                q.size_bytes
            ));
        }
        let f = &self.fake;
        if f.ttl_v4 == 0 || f.ttl_v6 == 0 {
            return Err("TTL фейка должен быть не меньше 1".to_owned());
        }
        if f.repeats > MAX_REPEATS {
            return Err(format!("число фейков {} больше {MAX_REPEATS}", f.repeats));
        }
        if f.payload_len > u16::MAX as usize {
            return Err(format!("длина фейка {} больше 65 535", f.payload_len));
        }
        if !(-30000..=30000).contains(&self.priority) {
            return Err(format!(
                "приоритет {} вне диапазона −30000..=30000",
                self.priority
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        Config::default().validate().unwrap();
    }

    #[test]
    fn invalid_values_are_reported() {
        let cases: Vec<Config> = vec![
            Config {
                tcp_ports: vec![],
                udp_ports: vec![],
                ..Config::default()
            },
            Config {
                shards: Some(65),
                ..Config::default()
            },
            Config {
                batch: 0,
                ..Config::default()
            },
            Config {
                queue: QueueConfig {
                    length: 31,
                    ..QueueConfig::default()
                },
                ..Config::default()
            },
            Config {
                queue: QueueConfig {
                    time_ms: 99,
                    ..QueueConfig::default()
                },
                ..Config::default()
            },
            Config {
                queue: QueueConfig {
                    size_bytes: 65_534,
                    ..QueueConfig::default()
                },
                ..Config::default()
            },
            Config {
                fake: FakeConfig {
                    ttl_v4: 0,
                    ..FakeConfig::default()
                },
                ..Config::default()
            },
            Config {
                fake: FakeConfig {
                    repeats: 17,
                    ..FakeConfig::default()
                },
                ..Config::default()
            },
            Config {
                priority: 30001,
                ..Config::default()
            },
        ];
        for cfg in &cases {
            assert!(cfg.validate().is_err(), "приняты настройки {cfg:?}");
        }
    }

    #[test]
    fn boundary_values_pass() {
        Config {
            batch: BATCH_MAX,
            shards: Some(MAX_SHARDS),
            fake: FakeConfig {
                repeats: MAX_REPEATS,
                ..FakeConfig::default()
            },
            priority: -30000,
            ..Config::default()
        }
        .validate()
        .unwrap();
    }
}
