//! Генерирует датаграммы QUIC Initial с настоящим ClientHello — для проверки
//! движка на стенде, где нет браузера: файлы отправляют из гостя на адрес
//! сервиса и смотрят на физическом адаптере хоста, что движок отправил вслед.
//!
//! ```text
//! cargo run --release --features testutil --example fixtures -- <папка>
//! ```
//!
//! Файлы:
//! * `quic-one-discord.bin` — ClientHello discord.com целиком в одном пакете;
//! * `quic-two-discord-a.bin`, `-b.bin` — ClientHello discord.com размером с
//!   браузерный, имя в конце, разрезан на два пакета;
//! * `quic-one-unlisted.bin` — ClientHello example.com: в хостлистах нет.
//! * `tls-two-discord.bin` — TLS-запись ClientHello discord.com размером с
//!   браузерный, имя в конце; её пишут в TCP-сокет одним куском, и стек режет
//!   запись на два сегмента.

use std::path::PathBuf;

use rabz::testutil;

fn main() {
    let dir = PathBuf::from(std::env::args().nth(1).expect("нужна папка для файлов"));
    std::fs::create_dir_all(&dir).expect("папка создаётся");
    let dcid = [0x11u8; 8];

    let single = testutil::client_hello("discord.com", 0);
    let frames = testutil::crypto_frame(0, &single[5..]);
    write(
        &dir,
        "quic-one-discord.bin",
        &testutil::quic_initial(1, &dcid, 0, &frames, 1200),
    );

    // Как у браузера: крупный блок до server_name, имя в хвосте.
    let large = testutil::client_hello_sni_last("discord.com", 1900);
    let handshake = &large[5..];
    let first = testutil::crypto_frame(0, &handshake[..1100]);
    let second = testutil::crypto_frame(1100, &handshake[1100..]);
    write(
        &dir,
        "quic-two-discord-a.bin",
        &testutil::quic_initial(1, &[0x21; 8], 0, &first, 1200),
    );
    write(
        &dir,
        "quic-two-discord-b.bin",
        &testutil::quic_initial(1, &[0x21; 8], 1, &second, 1200),
    );

    let unlisted = testutil::client_hello("example.com", 0);
    let frames = testutil::crypto_frame(0, &unlisted[5..]);
    write(
        &dir,
        "quic-one-unlisted.bin",
        &testutil::quic_initial(1, &[0x31; 8], 0, &frames, 1200),
    );
    write(
        &dir,
        "tls-two-discord.bin",
        &testutil::client_hello_sni_last("discord.com", 1900),
    );
    println!("файлы записаны в {}", dir.display());
}

fn write(dir: &std::path::Path, name: &str, bytes: &[u8]) {
    std::fs::write(dir.join(name), bytes).expect("файл записывается");
    println!("  {name}: {} байт", bytes.len());
}
