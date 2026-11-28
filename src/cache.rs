//! Локальный кэш вердиктов воркера.
//!
//! Кэш принадлежит одному потоку, поэтому в нём нет ни блокировок, ни атомарных
//! операций. Стратегия вытеснения — прямое отображение: новая запись заменяет
//! ту, что лежала в той же ячейке. Так повторные пакеты того же ресурса
//! обходятся без поиска по листам.

use std::hash::{BuildHasher, Hash, Hasher};
use std::net::IpAddr;

use crate::fx::BuildFx;

/// Самое длинное имя, которое кэш хранит целиком; более длинные идут мимо кэша.
pub const NAME_MAX: usize = 64;

/// Имя хоста, уместившееся в ячейку кэша.
#[derive(Clone, Copy, Debug)]
pub struct NameKey {
    len: u8,
    bytes: [u8; NAME_MAX],
}

impl NameKey {
    /// Ключ по имени; `None`, если имя длиннее [`NAME_MAX`].
    pub fn new(name: &[u8]) -> Option<Self> {
        let len = u8::try_from(name.len())
            .ok()
            .filter(|&len| len as usize <= NAME_MAX)?;
        let mut key = Self {
            len,
            bytes: [0; NAME_MAX],
        };
        key.bytes[..name.len()].copy_from_slice(name);
        Some(key)
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    /// Ключ пустого имени — им заполняются свободные ячейки.
    const EMPTY: Self = Self {
        len: 0,
        bytes: [0; NAME_MAX],
    };
}

// Хеш и сравнение — только по значимой части, чтобы не гонять 64 байта ради короткого имени.
impl Hash for NameKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(self.as_bytes());
    }
}

impl PartialEq for NameKey {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for NameKey {}

/// Ячейка таблицы с прямым отображением; `tag == 0` — ячейка пуста.
#[derive(Clone, Copy)]
struct Slot<K, V> {
    tag: u32,
    key: K,
    value: V,
}

struct DirectMap<K, V> {
    slots: Box<[Slot<K, V>]>,
    mask: usize,
    hits: u64,
    misses: u64,
}

impl<K: Copy + Eq + Hash, V: Copy + Default> DirectMap<K, V> {
    /// Таблица на `2^bits` ячеек; `empty` — ключ, которым заполняются свободные
    /// ячейки. `bits` ограничивается, чтобы таблица не разрослась.
    fn new(bits: u8, empty: K) -> Self {
        let bits = bits.clamp(4, 20);
        let slots = vec![
            Slot {
                tag: 0,
                key: empty,
                value: V::default()
            };
            1usize << bits
        ]
        .into_boxed_slice();
        Self {
            slots,
            mask: (1usize << bits) - 1,
            hits: 0,
            misses: 0,
        }
    }

    /// Возвращает значение по ключу; при промахе вычисляет его через `compute` и запоминает.
    fn get_or_insert_with(&mut self, key: &K, compute: impl FnOnce() -> V) -> V {
        let hash = BuildFx::default().hash_one(key);
        // Старшие биты выбирают ячейку: умножающий хеш разносят различия ключей
        // только в старшие биты, а младшие у соседних адресов часто совпадают.
        // Младшие биты отличают ключи, попавшие в одну ячейку.
        let index = (hash >> 32) as usize & self.mask;
        let tag = (hash as u32) | 1;
        let slot = &mut self.slots[index];
        if slot.tag == tag && slot.key == *key {
            self.hits += 1;
            return slot.value;
        }
        self.misses += 1;
        slot.tag = tag;
        slot.key = *key;
        slot.value = compute();
        slot.value
    }
}

/// Кэш вердиктов воркера: по адресам и по именам хоста.
pub struct VerdictCache {
    ips: DirectMap<IpAddr, bool>,
    names: DirectMap<NameKey, bool>,
}

impl VerdictCache {
    /// Кэш на `2^bits` ячеек каждого вида.
    pub fn new(bits: u8) -> Self {
        Self {
            ips: DirectMap::new(bits, IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
            names: DirectMap::new(bits, NameKey::EMPTY),
        }
    }

    /// Вердикт по адресу назначения: из кэша или вычисленный через `lookup`.
    pub fn ip(&mut self, ip: IpAddr, lookup: impl FnOnce() -> bool) -> bool {
        self.ips.get_or_insert_with(&ip, lookup)
    }

    /// Вердикт по имени хоста: из кэша или вычисленный через `lookup`.
    ///
    /// Имя длиннее [`NAME_MAX`] каждый раз уходит в `lookup`.
    pub fn name(&mut self, name: &[u8], lookup: impl FnOnce() -> bool) -> bool {
        match NameKey::new(name) {
            Some(key) => self.names.get_or_insert_with(&key, lookup),
            None => {
                self.names.misses += 1;
                lookup()
            }
        }
    }

    /// Суммарное число попаданий и промахов.
    pub fn hits_misses(&self) -> (u64, u64) {
        (
            self.ips.hits + self.names.hits,
            self.ips.misses + self.names.misses,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(last: u8) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, last))
    }

    /// Ячейка, в которую ключ попадает в таблице на `2^bits` ячеек.
    fn slot_of(key: &IpAddr) -> usize {
        (BuildFx::default().hash_one(key) >> 32) as usize & 0xFF
    }

    #[test]
    fn second_lookup_is_a_hit() {
        let mut cache = VerdictCache::new(8);
        assert!(!cache.ip(addr(1), || false));
        assert_eq!(cache.hits_misses(), (0, 1));
        // Теперь `lookup` не вызывается: значение взято из кэша.
        assert!(!cache.ip(addr(1), || unreachable!("должно быть в кэше")));
        assert_eq!(cache.hits_misses(), (1, 1));
        // Второй ключ лежит в другой ячейке и не вытесняет первый.
        let other = (2..=255u8)
            .map(addr)
            .find(|key| slot_of(key) != slot_of(&addr(1)))
            .expect("адрес с другой ячейкой");
        assert!(cache.ip(other, || true));
        assert!(!cache.ip(addr(1), || unreachable!("первый ключ вытеснен")));
        assert!(cache.ip(other, || unreachable!("должно быть в кэше")));
        assert_eq!(cache.hits_misses(), (3, 2));
    }

    #[test]
    fn neighbouring_addresses_do_not_share_a_slot() {
        // Адреса одной подсети /24 не должны сваливаться в одну ячейку: иначе
        // кэш вердиктов по адресам назначения промахивается при каждом пакете.
        let mut slots = std::collections::HashSet::new();
        for last in 0..=255u8 {
            slots.insert((BuildFx::default().hash_one(addr(last)) >> 32) as usize & 0xFFFF);
        }
        assert!(
            slots.len() >= 250,
            "различных ячеек для /24: {}",
            slots.len()
        );
        let mut v6 = std::collections::HashSet::new();
        for host in 0..=255u16 {
            let key = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, host));
            v6.insert((BuildFx::default().hash_one(key) >> 32) as usize & 0xFFFF);
        }
        assert!(
            v6.len() >= 250,
            "различных ячеек для IPv6 /120: {}",
            v6.len()
        );
    }

    #[test]
    fn colliding_key_replaces_the_previous_one() {
        // Таблица на 16 ячеек; подбираем два адреса, которым досталась одна ячейка.
        let mut table = DirectMap::<IpAddr, bool>::new(4, addr(0));
        let slot_of = |key: &IpAddr| (BuildFx::default().hash_one(key) >> 32) as usize & 0xF;
        let mut first_in_slot: [Option<IpAddr>; 16] = [None; 16];
        let mut pair = None;
        for last in 1..=255u8 {
            let key = addr(last);
            let slot = slot_of(&key);
            if let Some(other) = first_in_slot[slot] {
                pair = Some((other, key));
                break;
            }
            first_in_slot[slot] = Some(key);
        }
        // По принципу Дирихле пара найдётся: адресов больше, чем ячеек.
        let (first, second) = pair.expect("пара с общей ячейкой");
        assert!(table.get_or_insert_with(&first, || true));
        assert!(!table.get_or_insert_with(&second, || false));
        // Первый вытеснен: его вердикт снова вычисляется.
        assert!(!table.get_or_insert_with(&first, || false));
    }

    #[test]
    fn names_are_compared_by_content_not_by_buffer() {
        let mut cache = VerdictCache::new(8);
        assert!(cache.name(b"EXAMPLE.com", || true));
        assert!(cache.name(b"EXAMPLE.com", || unreachable!("должно быть в кэше")));
        // Регистр различается: это другой ключ.
        assert!(!cache.name(b"example.com", || false));
    }

    #[test]
    fn long_names_bypass_the_cache() {
        let long = vec![b'a'; NAME_MAX + 1];
        let mut cache = VerdictCache::new(8);
        assert!(cache.name(&long, || true));
        assert!(cache.name(&long, || true));
        assert_eq!(cache.hits_misses(), (0, 2));
        let fits = vec![b'a'; NAME_MAX];
        assert!(cache.name(&fits, || true));
        assert!(cache.name(&fits, || unreachable!("должно быть в кэше")));
    }

    #[test]
    fn table_size_is_clamped() {
        // Слишком малые и слишком большие значения не ломают таблицу.
        for (bits, cells) in [(0u8, 1 << 4), (3, 1 << 4), (12, 1 << 12), (40, 1 << 20)] {
            assert_eq!(
                DirectMap::<IpAddr, bool>::new(bits, addr(0)).slots.len(),
                cells
            );
        }
    }
}
