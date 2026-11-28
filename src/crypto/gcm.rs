//! Режим GCM (NIST SP 800-38D) на AES-128: зашифрование с меткой и
//! расшифровка с проверкой метки. Нонса — 12 байт, как в QUIC.

use super::aes::{Aes128, BLOCK_LEN};

pub const TAG_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
/// Неприводимый многочлен GF(2^128) в представлении GCM: биты 0, 1, 2 и 7.
const REDUCTION: u128 = 0xE1 << 120;

/// Умножение в GF(2^128) по алгоритму 1 из описания GCM.
///
/// Блок — большое целое из байтов в сетевом порядке; бит 0 по описанию —
/// старший бит числа, поэтому алгоритм переписывается напрямую.
fn multiply(x: u128, h: u128) -> u128 {
    let (mut z, mut v) = (0u128, h);
    for bit in 0..128 {
        if x >> (127 - bit) & 1 == 1 {
            z ^= v;
        }
        let low = v & 1;
        v >>= 1;
        if low == 1 {
            v ^= REDUCTION;
        }
    }
    z
}

/// Читает блок как большое целое.
fn load(block: &[u8; BLOCK_LEN]) -> u128 {
    u128::from_be_bytes(*block)
}

fn store(value: u128) -> [u8; BLOCK_LEN] {
    value.to_be_bytes()
}

/// GHASH: цепочка умножений по блокам `aad`, затем `data`, затем их длин в битах.
/// Результат — во внутреннем представлении.
fn ghash(h: u128, aad: &[u8], data: &[u8]) -> u128 {
    let mut y = 0u128;
    let mut absorb = |bytes: &[u8]| {
        for chunk in bytes.chunks(BLOCK_LEN) {
            let mut block = [0u8; BLOCK_LEN];
            block[..chunk.len()].copy_from_slice(chunk);
            y = multiply(y ^ load(&block), h);
        }
    };
    absorb(aad);
    absorb(data);
    let mut lengths = [0u8; BLOCK_LEN];
    lengths[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    lengths[8..].copy_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    multiply(y ^ load(&lengths), h)
}

/// Режим счётчика, начиная со счётчика в `counter`: `data` меняется на месте.
fn counter_mode(aes: &Aes128, mut counter: [u8; BLOCK_LEN], data: &mut [u8]) {
    for chunk in data.chunks_mut(BLOCK_LEN) {
        // Гамма — зашифрованное значение счётчика; сам счётчик не меняется.
        let mut stream = counter;
        aes.encrypt_block(&mut stream);
        for (byte, key) in chunk.iter_mut().zip(stream) {
            *byte ^= key;
        }
        // Инкремент младших 32 бит счётчика.
        let low = u32::from_be_bytes(
            counter[12..]
                .try_into()
                .expect("хвост блока равен 4 байтам"),
        );
        counter[12..].copy_from_slice(&low.wrapping_add(1).to_be_bytes());
    }
}

/// Метка: зашифрованный блок J0, сложенный по XOR с GHASH.
fn tag(aes: &Aes128, h: u128, nonce: &[u8; NONCE_LEN], aad: &[u8], data: &[u8]) -> [u8; TAG_LEN] {
    // J0 = нонса || 0^31 || 1.
    let mut block = [0u8; BLOCK_LEN];
    block[..NONCE_LEN].copy_from_slice(nonce);
    block[BLOCK_LEN - 1] = 1;
    aes.encrypt_block(&mut block);
    store(load(&block) ^ ghash(h, aad, data))
}

/// Начальный блок счётчика: J0, увеличенный на единицу.
fn first_counter(nonce: &[u8; NONCE_LEN]) -> [u8; BLOCK_LEN] {
    let mut block = [0u8; BLOCK_LEN];
    block[..NONCE_LEN].copy_from_slice(nonce);
    block[BLOCK_LEN - 1] = 2;
    block
}

/// Зашифровывает `data` на месте и возвращает метку.
pub fn gcm_encrypt(
    aes: &Aes128,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    data: &mut [u8],
) -> [u8; TAG_LEN] {
    let h = {
        let mut block = [0u8; BLOCK_LEN];
        aes.encrypt_block(&mut block);
        load(&block)
    };
    counter_mode(aes, first_counter(nonce), data);
    tag(aes, h, nonce, aad, data)
}

/// Расшифровывает `data` на месте; `true`, если метка сошлась.
///
/// При неверной метке содержимое `data` не имеет смысла.
pub fn gcm_decrypt(
    aes: &Aes128,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    data: &mut [u8],
    expected: &[u8; TAG_LEN],
) -> bool {
    let h = {
        let mut block = [0u8; BLOCK_LEN];
        aes.encrypt_block(&mut block);
        load(&block)
    };
    if tag(aes, h, nonce, aad, data) != *expected {
        return false;
    }
    counter_mode(aes, first_counter(nonce), data);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn nist_vectors() {
        // McGrew, Viega. The Galois/Counter Mode of Operation, приложения B:
        // тесты 1 и 3 — нулевой ключ и нонса, один нулевой блок и пустой текст.
        let aes = Aes128::new(&[0; 16]);
        let nonce = [0; NONCE_LEN];
        let mut one = [0u8; 16];
        let tag = gcm_encrypt(&aes, &nonce, &[], &mut one);
        assert_eq!(hex(&one), "0388dace60b6a392f328c2b971b2fe78");
        assert_eq!(hex(&tag), "ab6e47d42cec13bdf53a67b21257bddf");
        let mut none: [u8; 0] = [];
        assert_eq!(
            hex(&gcm_encrypt(&aes, &nonce, &[], &mut none)),
            "58e2fccefa7e3061367f1d57a4e7455a"
        );
    }

    #[test]
    fn counter_advances_between_blocks() {
        // RFC 9001, приложение A.2: ключ и нонса пакета Initial, первые два блока
        // шифртекста и открытого текста. Проверяет гамму на втором блоке — там,
        // где счётчик отличается от первого.
        let hex = |text: &str| -> Vec<u8> {
            text.as_bytes()
                .chunks(2)
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect()
        };
        let key: [u8; 16] = hex("1f369613dd76d5467730efcbe3b1a22d").try_into().unwrap();
        let nonce: [u8; NONCE_LEN] = hex("fa044b2f42a3fd3b46fb255e").try_into().unwrap();
        let mut data = hex("d1b1c98dd7689fb8ec11d242b123dc9bd8bab936b47d92ec356c0bab7df5976d");
        counter_mode(&Aes128::new(&key), first_counter(&nonce), &mut data);
        assert_eq!(
            hex("060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868"),
            data
        );
    }

    #[test]
    fn round_trip_and_tamper_detection() {
        let aes = Aes128::new(b"sixteen byte key");
        let nonce = [7; NONCE_LEN];
        let aad = b"header";
        for len in 0..80 {
            let plain: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let mut data = plain.clone();
            let tag = gcm_encrypt(&aes, &nonce, aad, &mut data);
            assert!(
                gcm_decrypt(&aes, &nonce, aad, &mut data, &tag),
                "длина {len}"
            );
            assert_eq!(data, plain);
            // Другая метка, другие AAD и изменённый текст отвергаются.
            let mut other = tag;
            other[3] ^= 1;
            assert!(!gcm_decrypt(&aes, &nonce, aad, &mut data, &other));
            assert!(!gcm_decrypt(&aes, &nonce, b"heades", &mut data, &tag));
            let mut changed = plain.clone();
            if let Some(first) = changed.first_mut() {
                *first ^= 0x80;
                assert!(!gcm_decrypt(&aes, &nonce, aad, &mut changed, &tag));
            }
        }
    }
}
