//! AES-128 (FIPS 197): шифрование одного блока и развёртка ключа.
//!
//! Нужно только шифрование: им считается и образец для снятия защиты
//! заголовка QUIC, и счётчик режима GCM — расшифровка в GCM устроена так же.

/// Блок AES в байтах.
pub const BLOCK_LEN: usize = 16;
/// Число раундов AES-128 плюс раунд начального сложения с ключом.
const ROUNDS: usize = 10;

/// Умножение в GF(2^8) с порождающим многочленом x^8 + x^4 + x^3 + x + 1.
const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    let mut bit = 0;
    while bit < 8 {
        if b & 1 != 0 {
            product ^= a;
        }
        let overflow = a & 0x80;
        a <<= 1;
        if overflow != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
        bit += 1;
    }
    product
}

/// Таблица замен: S(x) = аффинное преобразование обратного к `x` элемента поля.
///
/// Обратные берутся из таблицы логарифмов по образующему 3: обратный к g^k
/// равен g^(255−k). Считается при компиляции, поэтому 256 значений не набраны
/// руками и не могут содержать опечатку.
const fn build_sbox() -> [u8; 256] {
    let mut log = [0u8; 256];
    let mut alog = [0u8; 256];
    let mut power = 1u8;
    let mut exponent = 0;
    while exponent < 255 {
        log[power as usize] = exponent as u8;
        alog[exponent] = power;
        power = gf_mul(power, 3);
        exponent += 1;
    }
    let mut sbox = [0u8; 256];
    let mut value = 1;
    while value < 256 {
        let inverse = alog[(255 - log[value] as usize) % 255];
        let mut rotated = inverse;
        let mut substituted = inverse;
        let mut turn = 0;
        while turn < 4 {
            rotated = rotated.rotate_left(1);
            substituted ^= rotated;
            turn += 1;
        }
        sbox[value] = substituted ^ 0x63;
        value += 1;
    }
    sbox[0] = 0x63;
    sbox
}

const SBOX: [u8; 256] = build_sbox();

/// Ключ AES-128 с развёрнутым расписанием раундовых ключей.
#[derive(Clone)]
pub struct Aes128 {
    round_keys: [[u8; BLOCK_LEN]; ROUNDS + 1],
}

impl Aes128 {
    /// Развёртка ключа по FIPS 197, раздел 5.2.
    pub fn new(key: &[u8; 16]) -> Self {
        let mut round_keys = [[0u8; BLOCK_LEN]; ROUNDS + 1];
        round_keys[0] = *key;
        let mut round_constant = 1u8;
        for round in 1..=ROUNDS {
            let previous = round_keys[round - 1];
            let mut next = previous;
            // Первое слово: RotWord, SubWord и раундовая константа.
            let first = [
                SBOX[previous[13] as usize] ^ round_constant,
                SBOX[previous[14] as usize],
                SBOX[previous[15] as usize],
                SBOX[previous[12] as usize],
            ];
            next[..4]
                .iter_mut()
                .zip(first)
                .for_each(|(byte, value)| *byte ^= value);
            // Остальные слова — по четыре байта, каждое через XOR с предыдущим.
            for column in 1..4 {
                let at = column * 4;
                for byte in 0..4 {
                    next[at + byte] = previous[at + byte] ^ next[at + byte - 4];
                }
            }
            round_keys[round] = next;
            round_constant = gf_mul(round_constant, 2);
        }
        Self { round_keys }
    }

    /// Шифрует блок на месте.
    pub fn encrypt_block(&self, block: &mut [u8; BLOCK_LEN]) {
        add_round_key(block, &self.round_keys[0]);
        for key in &self.round_keys[1..ROUNDS] {
            substitute(block);
            shift_rows(block);
            mix_columns(block);
            add_round_key(block, key);
        }
        substitute(block);
        shift_rows(block);
        add_round_key(block, &self.round_keys[ROUNDS]);
    }

    /// Раундовый ключ — только для проверки расписания в тестах.
    #[cfg(test)]
    fn round_key(&self, round: usize) -> &[u8; BLOCK_LEN] {
        &self.round_keys[round]
    }
}

fn substitute(block: &mut [u8; BLOCK_LEN]) {
    for byte in block.iter_mut() {
        *byte = SBOX[*byte as usize];
    }
}

/// Сдвиг строк: строка `r` сдвигается влево на `r`; байты лежат по столбцам.
fn shift_rows(block: &mut [u8; BLOCK_LEN]) {
    *block = [
        block[0], block[5], block[10], block[15],
        block[4], block[9], block[14], block[3],
        block[8], block[13], block[2], block[7],
        block[12], block[1], block[6], block[11],
    ];
}

/// Перемешивание столбцов: каждый столбец умножается на матрицу МДП.
fn mix_columns(block: &mut [u8; BLOCK_LEN]) {
    for column in block.chunks_exact_mut(4) {
        let [a0, a1, a2, a3] = [column[0], column[1], column[2], column[3]];
        column[0] = gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3;
        column[1] = a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3;
        column[2] = a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3);
        column[3] = gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2);
    }
}

fn add_round_key(block: &mut [u8; BLOCK_LEN], key: &[u8; BLOCK_LEN]) {
    for (byte, key_byte) in block.iter_mut().zip(key) {
        *byte ^= key_byte;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> [u8; 16] {
        let bytes: Vec<u8> = (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect();
        bytes.try_into().unwrap()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn sbox_starts_like_fips_table() {
        // FIPS 197, рисунок 7: первые значения и известная пара 0x53 → 0xed.
        assert_eq!(&SBOX[..4], &[0x63, 0x7c, 0x77, 0x7b]);
        assert_eq!(SBOX[0x53], 0xed);
        assert_eq!(SBOX[0xff], 0x16);
        // Замена биективна.
        let mut seen = [false; 256];
        for &value in &SBOX {
            seen[value as usize] = true;
        }
        assert!(seen.into_iter().all(|yes| yes));
    }

    #[test]
    fn key_schedule_matches_fips_appendix() {
        // FIPS 197, приложение A.1: ключ и раундовый ключ раунда 1.
        let key = unhex("2b7e151628aed2a6abf7158809cf4f3c");
        let aes = Aes128::new(&key);
        assert_eq!(
            hex(aes.round_key(1)),
            "a0fafe1788542cb123a339392a6c7605"
        );
        assert_eq!(
            hex(aes.round_key(10)),
            "d014f9a8c9ee2589e13f0cc8b6630ca6"
        );
    }

    #[test]
    fn encrypts_like_fips_example() {
        // FIPS 197, пример C.1.
        let aes = Aes128::new(&unhex("000102030405060708090a0b0c0d0e0f"));
        let mut block = unhex("00112233445566778899aabbccddeeff");
        aes.encrypt_block(&mut block);
        assert_eq!(hex(&block), "69c4e0d86a7b0430d8cdb78070b4c55a");
    }
}
