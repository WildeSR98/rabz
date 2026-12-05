//! Кэш «адрес → имя» (`--ipcache-hostname` zapret2): по адресу сервера
//! вспоминает имя хоста, найденное раньше в другом потоке к тому же адресу.
//!
//! Правкам окна (`Youtube WS`) имя нужно уже на SYN — до того, как запрос его
//! назовёт: от имени зависит профиль, а от профиля — правится ли окно. Кэш
//! принадлежит одному воркеру: все пакеты к одному адресу попадают в один шард.
//! Нескольким именам может соответствовать один адрес — остаётся последнее
//! найденное, как в zapret2. Запись живёт `ipcache-lifetime` (по умолчанию два
//! часа) и не продлевается, пока адрес называет то же имя.

use std::collections::HashMap;
use std::net::IpAddr;

/// Больше адресов в кэше не держим; не влезшие вытесняют устаревшие.
const CAPACITY: usize = 4096;

struct Entry {
    name: Box<[u8]>,
    expires_ms: u64,
}

/// Кэш «адрес → имя» одного воркера.
pub struct IpCache {
    lifetime_ms: u64,
    entries: HashMap<IpAddr, Entry>,
}

impl IpCache {
    /// Кэш с временем жизни записи `lifetime_s` секунд.
    pub fn new(lifetime_s: u32) -> Self {
        Self {
            lifetime_ms: u64::from(lifetime_s) * 1000,
            entries: HashMap::new(),
        }
    }

    /// Число записей.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Имя хоста, найденное раньше для этого адреса, пока запись жива.
    pub fn get(&self, server: IpAddr, now_ms: u64) -> Option<&[u8]> {
        self.entries
            .get(&server)
            .filter(|entry| entry.expires_ms > now_ms)
            .map(|entry| &entry.name[..])
    }

    /// Запоминает имя хоста, найденное в потоке к адресу `server`. То же имя
    /// запись не обновляет.
    pub fn remember(&mut self, server: IpAddr, name: &[u8], now_ms: u64) {
        if name.is_empty() {
            return;
        }
        let expires_ms = now_ms.saturating_add(self.lifetime_ms);
        match self.entries.get_mut(&server) {
            Some(entry) => {
                if entry.name.as_ref() == name {
                    return;
                }
                // Одному адресу — несколько имён: остаётся последнее.
                entry.name = name.into();
                entry.expires_ms = expires_ms;
            }
            None => {
                if self.entries.len() >= CAPACITY {
                    self.entries.retain(|_, entry| entry.expires_ms > now_ms);
                    if self.entries.len() >= CAPACITY {
                        self.entries.clear();
                    }
                }
                self.entries.insert(
                    server,
                    Entry {
                        name: name.into(),
                        expires_ms,
                    },
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(212, 188, 37, 15));

    #[test]
    fn name_is_remembered_until_it_expires() {
        let mut cache = IpCache::new(7200);
        assert!(cache.get(SERVER, 0).is_none());
        cache.remember(SERVER, b"rr4.googlevideo.com", 1_000);
        assert_eq!(cache.get(SERVER, 1_001), Some(&b"rr4.googlevideo.com"[..]));
        assert_eq!(
            cache.get(SERVER, 1_000 + 7_200_000 - 1),
            Some(&b"rr4.googlevideo.com"[..])
        );
        assert_eq!(
            cache.get(SERVER, 1_000 + 7_200_000),
            None,
            "срок жизни истёк"
        );
        // То же имя не продлевает запись.
        cache.remember(SERVER, b"rr4.googlevideo.com", 5_000);
        assert_eq!(cache.get(SERVER, 7_201_000), None);
    }

    #[test]
    fn the_latest_name_wins() {
        let mut cache = IpCache::new(7200);
        cache.remember(SERVER, b"a.example.com", 0);
        cache.remember(SERVER, b"b.example.org", 10);
        assert_eq!(cache.get(SERVER, 10), Some(&b"b.example.org"[..]));
        // Другой адрес живёт своей записью.
        let other = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2));
        cache.remember(other, b"c.example.net", 10);
        assert_eq!(cache.get(other, 10), Some(&b"c.example.net"[..]));
        assert_eq!(cache.get(SERVER, 10), Some(&b"b.example.org"[..]));
        // Пустое имя не запоминается.
        cache.remember(SERVER, b"", 10);
        assert_eq!(cache.get(SERVER, 10), Some(&b"b.example.org"[..]));
    }

    #[test]
    fn full_cache_drops_expired_entries() {
        let mut cache = IpCache::new(60);
        for i in 0..CAPACITY as u32 {
            cache.remember(IpAddr::V4(std::net::Ipv4Addr::from(i)), b"old", 0);
        }
        // Все устарели — освобождается всё.
        cache.remember(
            IpAddr::V4(std::net::Ipv4Addr::from(0xff00_0000)),
            b"new",
            120_000,
        );
        assert_eq!(cache.len(), 1);
        assert_eq!(
            cache.get(IpAddr::V4(std::net::Ipv4Addr::from(0xff00_0000)), 120_000),
            Some(&b"new"[..])
        );
    }
}
