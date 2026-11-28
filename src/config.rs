//! Настройки движка: порты, шардирование, очереди, воздействия.

use crate::desync::{IpIdMode, MAX_SPLIT_PARTS};

/// Максимальный размер пачки приёма и отправки (`WINDIVERT_BATCH_MAX`).
pub const BATCH_MAX: usize = 255;

/// Больше шардов не заводим — как в образце `passthru` из набора WinDivert.
pub const MAX_SHARDS: usize = 64;

/// Потолок повторов каждого фейка.
pub const MAX_FAKES: usize = 16;
/// Потолок числа файлов фейков на один запрос.
pub const MAX_FAKE_FILES: usize = 8;
/// Потолок длины одного фейка в байтах.
pub const MAX_FAKE_LEN: usize = 1500;
/// Потолок числа позиций разреза.
pub const MAX_SPLIT_POSITIONS: usize = MAX_SPLIT_PARTS - 1;
/// Потолок длины перекрытия первого сегмента.
pub const MAX_OVERLAP: usize = 1500;
/// Наименьший MTU, при котором перекрытие имеет смысл.
pub const MTU_MIN: usize = 576;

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

/// Воздействие на запрос из листа: фейки перед ним и разрез.
///
/// По умолчанию — один фейк-копия запроса с TTL 7 без разреза.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesyncConfig {
    /// Файлы с содержимым фейков; пусто — фейк из самого запроса.
    pub fake_blobs: Vec<Vec<u8>>,
    /// Сколько раз отправить каждый фейк; 0 — без фейков.
    pub fake_repeats: u8,
    /// TTL фейка; `None` — как у запроса.
    pub fake_ttl: Option<u8>,
    /// Сдвиг номера последовательности фейка; 0 — как у запроса.
    pub fake_seq_offset: u32,
    /// Байт нагрузки во фейке из запроса; 0 — весь запрос.
    pub fake_len: usize,
    /// Дурение по таймштампу: фейк уходит с TSval, сдвинутым на `ts_increment`,
    /// и сервер отбрасывает его как устаревший.
    pub fooling_ts: bool,
    /// Сдвиг TSval фейка.
    pub ts_increment: i32,
    /// Позиции разреза нагрузки; пусто — без разреза.
    pub split_positions: Vec<usize>,
    /// Шаблон перекрытия первого сегмента, развёрнутый на всю длину
    /// перекрытия; пусто — без перекрытия.
    pub split_overlap: Vec<u8>,
    /// MTU пути; от него зависит, влезет ли перекрытие в первый сегмент.
    pub mtu: usize,
    /// Как назначать `ip_id` сгенерированным пакетам.
    pub ip_id: IpIdMode,
}

impl Default for DesyncConfig {
    fn default() -> Self {
        Self {
            fake_blobs: Vec::new(),
            fake_repeats: 1,
            fake_ttl: Some(7),
            fake_seq_offset: 0,
            fake_len: 0,
            fooling_ts: false,
            ts_increment: -600_000,
            split_positions: Vec::new(),
            split_overlap: Vec::new(),
            mtu: 1500,
            ip_id: IpIdMode::Seq,
        }
    }
}

impl DesyncConfig {
    /// Шаблон перекрытия длины `overlap`: `pattern`, повторяемый по кругу;
    /// пустой шаблон даёт нули.
    pub fn overlap_from(pattern: &[u8], overlap: usize) -> Vec<u8> {
        if pattern.is_empty() {
            return vec![0; overlap];
        }
        (0..overlap).map(|i| pattern[i % pattern.len()]).collect()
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
    pub desync: DesyncConfig,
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
            desync: DesyncConfig::default(),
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
        let d = &self.desync;
        if usize::from(d.fake_repeats) > MAX_FAKES {
            return Err(format!(
                "число повторов фейка {} больше {MAX_FAKES}",
                d.fake_repeats
            ));
        }
        if d.fake_blobs.len() > MAX_FAKE_FILES {
            return Err(format!(
                "число файлов фейков {} больше {MAX_FAKE_FILES}",
                d.fake_blobs.len()
            ));
        }
        if let Some(len) = d.fake_blobs.iter().map(Vec::len).max() {
            if len > MAX_FAKE_LEN {
                return Err(format!("фейк длиной {len} байт больше {MAX_FAKE_LEN}"));
            }
        }
        if d.fake_len > MAX_FAKE_LEN {
            return Err(format!("длина фейка {} больше {MAX_FAKE_LEN}", d.fake_len));
        }
        if d.fake_ttl == Some(0) {
            return Err("TTL фейка должен быть не меньше 1".to_owned());
        }
        if d.split_positions.len() > MAX_SPLIT_POSITIONS {
            return Err(format!(
                "число позиций разреза {} больше {MAX_SPLIT_POSITIONS}",
                d.split_positions.len()
            ));
        }
        if d.split_positions.contains(&0) {
            return Err("позиция разреза должна быть не меньше 1".to_owned());
        }
        if d.split_overlap.len() > MAX_OVERLAP {
            return Err(format!(
                "перекрытие {} байт больше {MAX_OVERLAP}",
                d.split_overlap.len()
            ));
        }
        if !(MTU_MIN..=u16::MAX as usize).contains(&d.mtu) {
            return Err(format!("MTU {} вне диапазона {MTU_MIN}..=65535", d.mtu));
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
                desync: DesyncConfig {
                    fake_ttl: Some(0),
                    ..DesyncConfig::default()
                },
                ..Config::default()
            },
            Config {
                desync: DesyncConfig {
                    fake_repeats: 17,
                    ..DesyncConfig::default()
                },
                ..Config::default()
            },
            Config {
                desync: DesyncConfig {
                    fake_blobs: vec![vec![0; 1501]],
                    ..DesyncConfig::default()
                },
                ..Config::default()
            },
            Config {
                desync: DesyncConfig {
                    split_positions: vec![0],
                    ..DesyncConfig::default()
                },
                ..Config::default()
            },
            Config {
                desync: DesyncConfig {
                    split_overlap: vec![0; 1501],
                    ..DesyncConfig::default()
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
            desync: DesyncConfig {
                fake_repeats: 16,
                fake_blobs: vec![vec![0; 1500]; 8],
                split_positions: vec![1; 1],
                split_overlap: vec![0; 1500],
                ..DesyncConfig::default()
            },
            priority: -30000,
            ..Config::default()
        }
        .validate()
        .unwrap();
    }

    #[test]
    fn overlap_pattern_wraps_around() {
        // Блоб 661 байт на перекрытие 664: последние три байта — снова начало блоба.
        let pattern: Vec<u8> = (0..661u16).map(|i| i as u8).collect();
        let overlap = DesyncConfig::overlap_from(&pattern, 664);
        assert_eq!(overlap.len(), 664);
        assert_eq!(&overlap[..661], &pattern[..]);
        assert_eq!(&overlap[661..], &pattern[..3]);
        assert_eq!(DesyncConfig::overlap_from(&[], 4), vec![0; 4]);
        assert!(DesyncConfig::overlap_from(&pattern, 0).is_empty());
    }
}
