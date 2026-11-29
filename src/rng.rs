//! Случайные байты для заполнения сгенерированного: подпись в опции MD5
//! signature дурения `md5sig`, поля фейка в правке `rnd`, чужое имя хоста в
//! `hostfakesplit`.
//!
//! xorshift64* с начальным состоянием из времени и адреса. Для заполнения
//! фейков этого достаточно: важна лишь неповторимость, а не криптография.

use std::time::{SystemTime, UNIX_EPOCH};

pub struct Rng(u64);

impl Rng {
    /// Новое состояние из времени и адреса самой структуры.
    pub fn from_entropy() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos() as u64);
        let address = &nanos as *const u64 as u64;
        // Ноль — запрещённое состояние xorshift.
        Self(nanos ^ address.rotate_left(17) ^ 0x9E37_79B9_7F4A_7C15 | 1)
    }

    /// Начальное состояние задано — для проверок.
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Заполняет `out` случайными байтами.
    pub fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fills_without_repeats_and_replays_from_a_seed() {
        let mut a = Rng::new(7);
        let mut b = Rng::new(7);
        let (mut x, mut y) = ([0u8; 32], [0u8; 32]);
        a.fill(&mut x);
        b.fill(&mut y);
        assert_eq!(x, y);
        assert!(x.iter().any(|&byte| byte != 0));
        // Неполные куски по 8 байтов тоже заполняются.
        let mut tail = [0u8; 13];
        a.fill(&mut tail);
        let mut again = [0u8; 13];
        b.fill(&mut again);
        assert_eq!(tail, again);
        assert!(tail.iter().any(|&byte| byte != 0));
        // Разные состояния дают разные последовательности; нулевое не застревает.
        assert_ne!(Rng::new(1).next_u64(), Rng::new(2).next_u64());
        assert_ne!(Rng::new(0).next_u64(), 0);
    }
}
