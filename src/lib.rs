//! Движок обхода DPI `rabz`.
//!
//! Перехватывает исходящие пакеты своего ПК через драйвер WinDivert, извлекает
//! из них имена хоста и адреса назначения, сверяет с листами и применяет
//! воздействия — фейк с низким TTL и разрез TCP.
//!
//! # Устройство
//!
//! | Модуль | Что делает |
//! |---|---|
//! | [`windivert`] | Привязки к `WinDivert.dll` 2.2 — безопасные обёртки над единственным `unsafe` |
//! | [`shard`] | Делит трафик между воркерами на уровне фильтра в ядре |
//! | [`packet`] | Разбор IPv4/IPv6/TCP/UDP и TLS ClientHello без копирования, контрольные суммы |
//! | [`lists`] | Хостлист и ипсет — неизменяемые структуры для чтения из всех потоков |
//! | [`cache`] | Локальный кэш вердиктов воркера |
//! | [`decide`] | Решение по пакету: имя хоста и адрес против листов |
//! | [`desync`] | Воздействия: построение фейка и частей разреза |
//! | [`engine`] | Воркеры с циклом `recv_ex` / `send_ex`, запуск и остановка |
//! | [`config`] | Настройки движка |
//!
//! `unsafe` встречается только в [`windivert`] и [`console`]. Обе обёртки
//! изолированы: остальной код работает через их безопасные типы.
//!
//! Терминология — в `CONTEXT.md` проекта.

pub mod cache;
pub mod config;
#[cfg(windows)]
pub mod console;
pub mod decide;
pub mod desync;
#[cfg(windows)]
pub mod engine;
pub(crate) mod fx;
pub mod lists;
pub mod packet;
pub mod shard;
pub mod stats;
#[cfg(feature = "testutil")]
pub mod testutil;
#[cfg(windows)]
pub mod windivert;
#[cfg(windows)]
mod worker;
