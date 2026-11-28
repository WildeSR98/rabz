//! HMAC (RFC 2104) и HKDF (RFC 5869) на SHA-256.

use super::sha256::{DIGEST_LEN, Sha256};

const BLOCK_LEN: usize = 64;
const OPAD: u8 = 0x5c;
const IPAD: u8 = 0x36;

/// HMAC-SHA256 от `data` с ключом `key`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; DIGEST_LEN] {
    // Ключ длиннее блока заменяется своим хешем; затем дополняется до блока.
    let mut block = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        block[..DIGEST_LEN].copy_from_slice(&super::sha256::sha256(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut hash = Sha256::new();
    hash.update(&block.map(|byte| byte ^ IPAD));
    hash.update(data);
    let inner = hash.finalize();
    let mut hash = Sha256::new();
    hash.update(&block.map(|byte| byte ^ OPAD));
    hash.update(&inner);
    hash.finalize()
}

/// HKDF-Extract: псевдослучайный ключ из соли и входного материала.
///
/// Пустая соль — 32 нулевых байта.
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; DIGEST_LEN] {
    if salt.is_empty() {
        hmac_sha256(&[0u8; DIGEST_LEN], ikm)
    } else {
        hmac_sha256(salt, ikm)
    }
}

/// HKDF-Expand: разворачивает `prk` в `out`, используя `info` без копирования.
///
/// Не более 255 блоков; для больших `out` заполняет лишь начало.
pub fn hkdf_expand(prk: &[u8], info: &[u8], out: &mut [u8]) {
    // T(i) = HMAC(PRK, T(i−1) || info || i); блоки соединяются по порядку.
    let mut counter: u8 = 1;
    let mut have_previous = false;
    let mut previous = [0u8; DIGEST_LEN];
    for chunk in out.chunks_mut(DIGEST_LEN).take(255) {
        let mut input = Vec::with_capacity(2 * DIGEST_LEN + info.len() + 1);
        if have_previous {
            input.extend_from_slice(&previous);
        }
        input.extend_from_slice(info);
        input.push(counter);
        previous = hmac_sha256(prk, &input);
        chunk.copy_from_slice(&previous[..chunk.len()]);
        have_previous = true;
        counter = counter.wrapping_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn hmac_rfc_4231() {
        // RFC 4231, примеры 1 и 2.
        let key = [0x0b; 20];
        assert_eq!(
            hex(&hmac_sha256(&key, b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn hkdf_rfc_5869() {
        // RFC 5869, примеры 1 и 3: солями 13 байт и пустой.
        let ikm = [0x0b; 22];
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let mut out = [0u8; 42];

        let prk = hkdf_extract(&unhex("000102030405060708090a0b0c"), &ikm);
        assert_eq!(
            hex(&prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        hkdf_expand(&prk, &info, &mut out);
        assert_eq!(
            hex(&out),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
             34007208d5b887185865"
        );

        let prk = hkdf_extract(&[], &ikm);
        assert_eq!(
            hex(&prk),
            "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
        );
        hkdf_expand(&prk, &[], &mut out);
        assert_eq!(
            hex(&out),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d\
             9d201395faa4b61a96c8"
        );
    }
}
