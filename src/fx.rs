//! Быстрый нешифрующий хеш для ключей-байт: доменных имён и адресов.
//!
//! Такой хеш не защищает от подбора ключей, но в таблицы ключи кладём мы сами
//! (листами), а значения из сети в них только ищутся.

use std::collections::HashSet;
use std::hash::{BuildHasherDefault, Hasher};

/// Множество с хешем [`FxHasher`].
pub(crate) type Set<T> = HashSet<T, BuildHasherDefault<FxHasher>>;

/// Построитель хеша по умолчанию для [`FxHasher`].
pub(crate) type BuildFx = BuildHasherDefault<FxHasher>;

/// Умножение после каждого слова — как в схеме `rustc-hash`.
const K: u64 = 0xf135_7aea_2e62_a9c5;

/// Умножение финального перемешивания.
const AVALANCHE: u64 = 0xd6e8_feb8_6659_fd93;

/// Хеш по схеме `rustc-hash`: слово вращается и умножается.
///
/// На коротких ключах в разы быстрее SipHash из стандартной библиотеки.
#[derive(Default)]
pub struct FxHasher {
    hash: u64,
}

impl FxHasher {
    #[inline]
    fn add(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(K);
    }
}

impl Hasher for FxHasher {
    fn write(&mut self, bytes: &[u8]) {
        let mut rest = bytes;
        while rest.len() >= 8 {
            self.add(u64::from_le_bytes(
                rest[..8].try_into().expect("ровно 8 байт"),
            ));
            rest = &rest[8..];
        }
        if rest.len() & 4 != 0 {
            self.add(u32::from_le_bytes(rest[..4].try_into().expect("ровно 4 байта")) as u64);
            rest = &rest[4..];
        }
        if rest.len() & 2 != 0 {
            self.add(u16::from_le_bytes(rest[..2].try_into().expect("ровно 2 байта")) as u64);
            rest = &rest[2..];
        }
        if let Some(byte) = rest.first() {
            self.add(u64::from(*byte));
        }
    }

    fn write_u8(&mut self, i: u8) {
        self.add(u64::from(i));
    }

    fn write_u16(&mut self, i: u16) {
        self.add(u64::from(i));
    }

    fn write_u32(&mut self, i: u32) {
        self.add(u64::from(i));
    }

    fn write_u64(&mut self, i: u64) {
        self.add(i);
    }

    fn write_usize(&mut self, i: usize) {
        self.add(i as u64);
    }

    fn finish(&self) -> u64 {
        // Умножение после каждого слова разносит различия только в старшие биты:
        // у адресов одной подсети они в младших битах совпадают. Финальное
        // перемешивание тянет старшие биты вниз — иначе кэш по адресам
        // назначения сажал бы всю подсеть в одну ячейку.
        let mut hash = self.hash;
        hash ^= hash >> 32;
        hash = hash.wrapping_mul(AVALANCHE);
        hash ^= hash >> 32;
        hash = hash.wrapping_mul(AVALANCHE);
        hash ^ (hash >> 32)
    }
}
