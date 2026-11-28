//! Ипсет: адреса и подсети IPv4 и IPv6 в текстовом формате запрета.
//!
//! Подсети одного семейства склеиваются в непересекающиеся интервалы адресов.
//! Для IPv4 интервалы дополнительно индексируются первым `/16`: адрес смотрит
//! свою ячейку индекса и дочитывает лишь несколько интервалов, так что даже
//! сотни тысяч подсетей не превращают проверку в обход дерева.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Ипсет, готовый к проверкам из любого числа потоков.
#[derive(Debug, Default)]
pub struct IpSet {
    v4: V4Index,
    v6: V6Index,
    entries: usize,
    /// Строки, которые не удалось прочитать как адрес или подсеть.
    pub skipped: usize,
}

impl IpSet {
    /// Пустой ипсет.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Читает ипсет из текста в формате запрета: `1.2.3.0/24`, `2001:db8::/32`,
    /// одиночный адрес без маски. Комментарии — от `#` до конца строки.
    pub fn from_text(text: &str) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        let mut skipped = 0;
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or_default().trim();
            let Some(token) = line.split_whitespace().next() else {
                continue;
            };
            match parse_cidr(token) {
                Some((IpAddr::V4(addr), prefix)) => v4.push(v4_range(addr, prefix)),
                Some((IpAddr::V6(addr), prefix)) => v6.push(v6_range(addr, prefix)),
                None => skipped += 1,
            }
        }
        let entries = v4.len() + v6.len();
        Self {
            v4: V4Index::build(&merge(v4, |hi| hi.saturating_add(1))),
            v6: V6Index {
                intervals: merge(v6, |hi| hi.saturating_add(1)),
            },
            entries,
            skipped,
        }
    }

    /// Число прочитанных записей.
    pub fn len(&self) -> usize {
        self.entries
    }

    /// Список без записей.
    pub fn is_empty(&self) -> bool {
        self.entries == 0
    }

    /// Подходит ли адрес под какую-нибудь подсеть.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(addr) => self.v4.contains(addr.to_bits()),
            IpAddr::V6(addr) => match addr.to_ipv4_mapped() {
                // Адрес вида `::ffff:1.2.3.4` — это IPv4.
                Some(v4) => self.v4.contains(v4.to_bits()),
                None => self.v6.contains(addr.to_bits()),
            },
        }
    }
}

/// Читает `адрес/длина` или одиночный адрес.
fn parse_cidr(token: &str) -> Option<(IpAddr, u8)> {
    let (addr_text, prefix_text) = match token.split_once('/') {
        Some((addr, prefix)) => (addr, prefix),
        None => (token, ""),
    };
    let addr: IpAddr = addr_text.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = if prefix_text.is_empty() {
        max
    } else {
        prefix_text
            .parse::<u8>()
            .ok()
            .filter(|&prefix| prefix <= max)?
    };
    Some((addr, prefix))
}

fn v4_range(addr: Ipv4Addr, prefix: u8) -> (u32, u32) {
    let host_bits = 32 - u32::from(prefix);
    let mask = if host_bits == 32 {
        0
    } else {
        u32::MAX << host_bits
    };
    // Биты узла за пределами маски отбрасываются: 1.2.3.4/24 — это 1.2.3.0/24.
    let lo = addr.to_bits() & mask;
    (lo, lo | !mask)
}

fn v6_range(addr: Ipv6Addr, prefix: u8) -> (u128, u128) {
    let host_bits = 128 - u32::from(prefix);
    let mask = if host_bits == 128 {
        0
    } else {
        u128::MAX << host_bits
    };
    let lo = addr.to_bits() & mask;
    (lo, lo | !mask)
}

/// Склеивает пересекающиеся и соседние интервалы; `successor` даёт следующий адрес.
fn merge<T: Ord + Copy>(mut intervals: Vec<(T, T)>, successor: impl Fn(T) -> T) -> Vec<(T, T)> {
    intervals.sort_unstable();
    let mut merged: Vec<(T, T)> = Vec::with_capacity(intervals.len());
    for (lo, hi) in intervals {
        match merged.last_mut() {
            // Соседние склеиваются тоже: два /24 подряд дают целый /23.
            Some((_, last_hi)) if lo <= successor(*last_hi) => {
                if hi > *last_hi {
                    *last_hi = hi;
                }
            }
            _ => merged.push((lo, hi)),
        }
    }
    merged
}

/// Ячейка индекса IPv4: блок `/16` пуст, покрыт целиком или ссылается на кусок.
const EMPTY: u32 = 0;
const FULL: u32 = 1;

/// Индекс IPv4: таблица блоков `/16` и куски интервалов младших 16 бит.
#[derive(Debug)]
struct V4Index {
    /// На блок: `EMPTY`, `FULL` или номер куска + 2.
    top: Vec<u32>,
    /// Границы кусков в `intervals`; длина на единицу больше числа кусков.
    starts: Vec<u32>,
    /// Интервалы младших 16 бит, сгруппированные по кускам.
    intervals: Vec<(u16, u16)>,
}

impl Default for V4Index {
    fn default() -> Self {
        Self {
            top: Vec::new(),
            starts: vec![0],
            intervals: Vec::new(),
        }
    }
}

impl V4Index {
    fn build(merged: &[(u32, u32)]) -> Self {
        const BLOCKS: usize = 1 << 16;
        // Какие блоки покрыты целиком.
        let mut full = vec![false; BLOCKS];
        for &(lo, hi) in merged {
            for (block, low, high) in pieces_of(lo, hi) {
                full[block as usize] |= low == 0 && high == u16::MAX;
            }
        }
        // Сколько кусочков достаётся каждому непокрытому блоку.
        let mut counts = vec![0u32; BLOCKS];
        let mut pieces = 0usize;
        for &(lo, hi) in merged {
            for (block, _, _) in pieces_of(lo, hi) {
                if !full[block as usize] {
                    counts[block as usize] += 1;
                    pieces += 1;
                }
            }
        }
        // Нумерация кусков: блоки идут по возрастанию адресов.
        let mut top = vec![EMPTY; BLOCKS];
        let mut starts = Vec::with_capacity(pieces + 1);
        starts.push(0);
        for block in 0..BLOCKS {
            if full[block] {
                top[block] = FULL;
            } else if counts[block] != 0 {
                top[block] = starts.len() as u32 + 1;
                let end = starts[starts.len() - 1] + counts[block];
                starts.push(end);
            }
        }
        // Раскладка: внутри блока интервалы следуют по возрастанию.
        let mut intervals = vec![(0u16, 0u16); pieces];
        let mut fill = vec![0u32; BLOCKS];
        for block in 0..BLOCKS {
            if top[block] >= 2 {
                fill[block] = starts[top[block] as usize - 2];
            }
        }
        for &(lo, hi) in merged {
            for (block, low, high) in pieces_of(lo, hi) {
                if top[block as usize] >= 2 {
                    intervals[fill[block as usize] as usize] = (low, high);
                    fill[block as usize] += 1;
                }
            }
        }
        Self {
            top,
            starts,
            intervals,
        }
    }

    #[inline]
    fn contains(&self, addr: u32) -> bool {
        let slot = self.top[(addr >> 16) as usize];
        if slot < 2 {
            return slot == FULL;
        }
        let chunk = slot as usize - 2;
        let from = self.starts[chunk] as usize;
        let to = self.starts[chunk + 1] as usize;
        let low = (addr & 0xFFFF) as u16;
        // Интервалы в куске упорядочены; выходим, как только адрес левее очередного.
        for &(lo, hi) in &self.intervals[from..to] {
            if low < lo {
                return false;
            }
            if low <= hi {
                return true;
            }
        }
        false
    }
}

/// Куски интервала старших 16 бит, попадающие каждый в один блок `/16`.
fn pieces_of(lo: u32, hi: u32) -> impl Iterator<Item = (u32, u16, u16)> {
    let (first, last) = (lo >> 16, hi >> 16);
    (first..=last).map(move |block| {
        let low = if block == first {
            (lo & 0xFFFF) as u16
        } else {
            0
        };
        let high = if block == last {
            (hi & 0xFFFF) as u16
        } else {
            u16::MAX
        };
        (block, low, high)
    })
}

/// Индекс IPv6: непересекающиеся интервалы 128-битных адресов.
#[derive(Debug, Default)]
struct V6Index {
    intervals: Vec<(u128, u128)>,
}

impl V6Index {
    #[inline]
    fn contains(&self, addr: u128) -> bool {
        // Последний интервал с началом не правее адреса.
        let i = self.intervals.partition_point(|&(lo, _)| lo <= addr);
        i > 0 && addr <= self.intervals[i - 1].1
    }
}
