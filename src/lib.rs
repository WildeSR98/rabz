//! Движок обхода DPI `rabz`.
//!
//! Перехватывает пакеты своего ПК через драйвер WinDivert, извлекает из них
//! имена хоста и адреса назначения, подбирает по ним профиль стратегии и
//! применяет воздействия — фейки, разрез и правки окна. Заодно следит за потоками
//! и пополняет автолист именами хостов, которые провайдер блокирует.
//!
//! # Устройство
//!
//! | Модуль | Что делает |
//! |---|---|
//! | [`windivert`] | Привязки к `WinDivert.dll` 2.2 — безопасные обёртки над единственным `unsafe` |
//! | [`shard`] | Делит трафик между воркерами на уровне фильтра в ядре |
//! | [`packet`] | Разбор IPv4/IPv6/TCP/UDP, TLS, HTTP и QUIC без копирования, контрольные суммы |
//! | [`crypto`] | Шифры для расшифровки пакета Initial в QUIC |
//! | [`lists`] | Хостлист, ипсет и автолист |
//! | [`flow`] | Таблица потоков воркера: профиль потока, счётчики, сборка запроса из частей |
//! | [`ipcache`] | Кэш «адрес → имя»: имя хоста для нового потока до того, как запрос его назовёт |
//! | [`decide`] | Решение по пакету: профиль, воздействие, события детектора |
//! | [`detect`] | Серии неудач по именам хоста |
//! | [`desync`] | Воздействия: построение фейка и частей разреза |
//! | [`rng`] | Случайные байты для заполнения сгенерированных пакетов |
//! | [`cpu`] | Процессорное время движка — для замера скорости |
//! | [`toml`], [`strategy`] | Файл стратегии и его разбор |
//! | [`settings`] | Файл настроек: активная стратегия, папка листов, уровень журнала |
//! | [`tlsfake`] | Встроенный фейк zapret для TLS и его правки (`rnd`, `dupsid`, `sni=`) |
//! | [`engine`] | Воркеры с циклом `recv_ex` / `send_ex`, запуск и остановка |
//! | [`config`] | Настройки движка и параметры воздействия |
//! | [`update`] | Обновление листов из репозитория запрета |
//! | [`watch`] | Слежение за файлами листов: изменение замечается без перезапуска |

#[cfg(windows)]
pub mod app;
pub mod cache;
pub mod config;
#[cfg(windows)]
pub mod console;
pub mod cpu;
pub mod crypto;
pub mod decide;
pub mod desync;
pub mod detect;
#[cfg(windows)]
pub mod engine;
pub mod flow;
pub(crate) mod fx;
pub mod ipcache;
pub mod lists;
pub mod packet;
pub mod rng;
#[cfg(windows)]
pub mod service;
pub mod settings;
pub mod shard;
pub mod stats;
pub mod strategy;
#[cfg(windows)]
pub mod tester;
#[cfg(feature = "testutil")]
pub mod testutil;
pub mod tlsfake;
pub mod toml;
#[cfg(windows)]
pub mod update;
pub mod watch;
#[cfg(windows)]
pub mod windivert;
#[cfg(windows)]
mod worker;
