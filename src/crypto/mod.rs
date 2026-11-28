//! Шифры для расшифровки пакета Initial в QUIC: SHA-256, HMAC и HKDF, AES-128, GCM.
//!
//! Всё написано по стандартам без `unsafe` и проверяется на тестовых векторах
//! из RFC. Здесь нет задач безопасности: расшифровка нужна лишь затем, чтобы
//! прочитать имя хоста в ClientHello, поэтому важно только совпадение с эталоном.
//!
//! Что не поддерживается: ChaCha20-Poly1305 и AES-256 — клиент, который
//! предлагает их первыми, расшифровке не поддаётся (как и в zapret).

pub mod aes;
pub mod gcm;
pub mod hkdf;
pub mod sha256;

pub use aes::Aes128;
pub use gcm::{gcm_decrypt, gcm_encrypt};
pub use hkdf::{hkdf_expand, hkdf_extract, hmac_sha256};
pub use sha256::{DIGEST_LEN, sha256};
