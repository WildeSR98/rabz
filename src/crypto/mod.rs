//! Шифры для расшифровки пакета Initial в QUIC: SHA-256, HMAC и HKDF, AES-128, GCM.
//!
//! Всё взято из RustCrypto — крейты `sha2`, `hkdf`, `aes`, `aes-gcm` — и
//! проверяется на тестовых векторах из RFC и NIST. Задач безопасности здесь
//! нет: расшифровка нужна лишь затем, чтобы прочитать имя хоста в ClientHello,
//! поэтому важно только совпадение с эталоном.
//!
//! Что не поддерживается: ChaCha20-Poly1305 и AES-256 — клиент, который
//! предлагает их первыми, расшифровке не поддаётся (как и в zapret).

use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{AeadInOut, Nonce, Tag};
use hkdf::Hkdf;
use sha2::Sha256;

/// Длина SHA-256.
pub const DIGEST_LEN: usize = 32;
/// Длина блока AES.
pub const BLOCK_LEN: usize = 16;
/// Длина нонсы GCM.
pub const NONCE_LEN: usize = 12;
/// Длина метки GCM.
pub const TAG_LEN: usize = 16;

/// AES-128: один блок — для защиты заголовка QUIC, в режиме GCM — для пакета.
#[derive(Clone)]
pub struct Aes128(aes::Aes128);

impl Aes128 {
    pub fn new(key: &[u8; 16]) -> Self {
        Self(aes::Aes128::new(&Array::from(*key)))
    }

    /// Шифрует один блок на месте.
    pub fn encrypt_block(&self, block: &mut [u8; BLOCK_LEN]) {
        let mut array = Array::from(*block);
        self.0.encrypt_block(&mut array);
        *block = array.into();
    }
}

/// HKDF-Extract: псевдослучайный ключ из соли и входного материала.
///
/// Пустая соль — 32 нулевых байта.
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; DIGEST_LEN] {
    let salt = (!salt.is_empty()).then_some(salt);
    let (prk, _) = Hkdf::<Sha256>::extract(salt, ikm);
    let mut out = [0u8; DIGEST_LEN];
    out.copy_from_slice(&prk);
    out
}

/// HKDF-Expand: разворачивает `prk` в `out`, используя `info` без копирования.
///
/// Ошибка возможна лишь для `out` длиннее 255 блоков — таких вызовов нет; тогда
/// `out` остаётся нетронутым.
pub fn hkdf_expand(prk: &[u8], info: &[u8], out: &mut [u8]) {
    if let Ok(hkdf) = Hkdf::<Sha256>::from_prk(prk) {
        let _ = hkdf.expand(info, out);
    }
}

/// Зашифровывает `data` на месте и возвращает метку.
pub fn gcm_encrypt(
    aes: &Aes128,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    data: &mut [u8],
) -> [u8; TAG_LEN] {
    let cipher = Aes128Gcm::from(aes.0.clone());
    let nonce = Nonce::<Aes128Gcm>::try_from(&nonce[..]).expect("нонса GCM — 12 байтов");
    let tag = cipher
        .encrypt_inout_detached(&nonce, aad, data.into())
        .expect("шифрование GCM не ошибается");
    tag.as_slice().try_into().expect("метка GCM — 16 байтов")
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
    let cipher = Aes128Gcm::from(aes.0.clone());
    let nonce = Nonce::<Aes128Gcm>::try_from(&nonce[..]).expect("нонса GCM — 12 байтов");
    let tag = Tag::<Aes128Gcm>::try_from(&expected[..]).expect("метка GCM — 16 байтов");
    cipher
        .decrypt_inout_detached(&nonce, aad, data.into(), &tag)
        .is_ok()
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
    fn hkdf_rfc_5869() {
        // Примеры 1 и 3: солями 13 байт и пустой.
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

    #[test]
    fn aes_encrypts_like_fips_example() {
        // FIPS 197, пример C.1.
        let key: [u8; 16] = unhex("000102030405060708090a0b0c0d0e0f")
            .try_into()
            .unwrap();
        let mut block: [u8; 16] = unhex("00112233445566778899aabbccddeeff")
            .try_into()
            .unwrap();
        Aes128::new(&key).encrypt_block(&mut block);
        assert_eq!(hex(&block), "69c4e0d86a7b0430d8cdb78070b4c55a");
    }

    #[test]
    fn rfc_9001_keys_and_server_initial() {
        // RFC 9001, приложения A.1 и A.3: соль и DCID → секрет Initial → ключ, IV
        // и ключ защиты заголовка сервера; шифрование пакета Initial сервера с
        // номером 1. Метки HKDF-Expand-Label даны в RFC целиком.
        let salt = unhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a");
        let cid = unhex("8394c8f03e515708");
        let initial = hkdf_extract(&salt, &cid);
        assert_eq!(
            hex(&initial),
            "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"
        );
        let mut secret = [0u8; DIGEST_LEN];
        hkdf_expand(
            &initial,
            &unhex("00200f746c7331332073657276657220696e00"),
            &mut secret,
        );
        assert_eq!(
            hex(&secret),
            "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"
        );
        let mut key = [0u8; 16];
        hkdf_expand(
            &secret,
            &unhex("00100e746c7331332071756963206b657900"),
            &mut key,
        );
        assert_eq!(hex(&key), "cf3a5331653c364c88f0f379b6067e37");
        let mut iv = [0u8; NONCE_LEN];
        hkdf_expand(
            &secret,
            &unhex("000c0d746c733133207175696320697600"),
            &mut iv,
        );
        assert_eq!(hex(&iv), "0ac1493ca1905853b0bba03e");
        let mut hp = [0u8; 16];
        hkdf_expand(
            &secret,
            &unhex("00100d746c733133207175696320687000"),
            &mut hp,
        );
        assert_eq!(hex(&hp), "c206b8d9b9f0f37644430b490eeaa314");

        // Пакет Initial сервера с номером 1: нонса — IV с номером пакета в конце,
        // AAD — заголовок. Метка считается только по шифртексту кадров, а номер
        // пакета шифруется той же гаммой следом, в пакет не входит, — поэтому
        // эталон проверяется расшифровкой.
        let mut nonce = iv;
        nonce[NONCE_LEN - 1] ^= 1;
        let plain = unhex(
            "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739\
             88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94\
             0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00\
             020304",
        );
        let aad = unhex("c1000000010008f067a5502a4262b50040750001");
        let cipher = unhex(
            "5a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f\
             5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73\
             cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06edbb7aaf2f58891850\
             abbdca",
        );
        let tag: [u8; TAG_LEN] = unhex("3d20398c276456cbc42158407dd074ee")
            .try_into()
            .unwrap();
        let aes = Aes128::new(&key);
        let mut data = cipher.clone();
        assert!(gcm_decrypt(&aes, &nonce, &aad, &mut data, &tag));
        assert_eq!(data, plain);
        // Изменённый шифртекст, изменённый заголовок и другая метка отвергаются.
        let mut changed = cipher.clone();
        changed[40] ^= 1;
        assert!(!gcm_decrypt(&aes, &nonce, &aad, &mut changed, &tag));
        let mut other = aad.clone();
        other[0] ^= 1;
        let mut data = cipher.clone();
        assert!(!gcm_decrypt(&aes, &nonce, &other, &mut data, &tag));
        let mut data = cipher.clone();
        assert!(!gcm_decrypt(&aes, &nonce, &aad, &mut data, &[0; TAG_LEN]));
    }

    #[test]
    fn rfc_9001_header_protection_mask() {
        // RFC 9001, приложение A.2: маска — первые байты AES-ECB от образца,
        // шифрованного ключом защиты заголовка клиента.
        let hp: [u8; 16] = unhex("9f50449e04a0e810283a1e9933adedd2")
            .try_into()
            .unwrap();
        let mut sample: [u8; BLOCK_LEN] = unhex("d1b1c98dd7689fb8ec11d242b123dc9b")
            .try_into()
            .unwrap();
        Aes128::new(&hp).encrypt_block(&mut sample);
        assert_eq!(hex(&sample[..5]), "437b9aec36");
    }

    #[test]
    fn gcm_round_trip_and_tamper_detection() {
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
