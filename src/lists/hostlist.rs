//! Хостлист в текстовом формате запрета.
//!
//! Правила те же, что в `hostlist.c` движка zapret:
//!
//! * строка, начинающаяся с `#`, `;` или `/`, — комментарий;
//! * запись `example.com` подходит самому домену и всем поддоменам;
//! * запись `^example.com` — строгое совпадение: только само имя, без поддоменов.
//!
//! Записи с `*.` zapret не поддерживает — они хранятся буквально и никогда не
//! совпадают, — поэтому здесь они отбрасываются. Записи разбираются один раз при
//! загрузке; проверка имени по списку аллокаций не делает.

use crate::fx::{BuildFx, Set};

/// Самое длинное имя хоста, которое имеет смысл проверять.
pub const HOST_MAX: usize = 253;

/// Хостлист, готовый к проверкам из любого числа потоков.
#[derive(Debug, Default)]
pub struct HostList {
    /// Записи вида `example.com`: подходят поддоменам.
    plain: Set<Box<[u8]>>,
    /// Записи вида `^example.com`: только точное совпадение.
    strict: Set<Box<[u8]>>,
    /// Строки, которые не удалось прочитать как запись.
    pub skipped: usize,
}

/// Запись после нормализации.
enum Entry {
    Plain(Box<[u8]>),
    Strict(Box<[u8]>),
}

impl HostList {
    /// Пустой хостлист.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Читает хостлист из текста в формате запрета.
    ///
    /// Комментарий — строка, начинающаяся с `#`, `;` или `/`, либо часть строки
    /// от `#`. В строке формата `hosts` (`0.0.0.0 ads.example.com`) берётся
    /// последнее слово.
    pub fn from_text(text: &str) -> Self {
        let estimate = text.lines().count();
        let mut list = Self {
            plain: Set::with_capacity_and_hasher(estimate, BuildFx::default()),
            strict: Set::with_capacity_and_hasher(estimate, BuildFx::default()),
            skipped: 0,
        };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with(['#', ';', '/']) {
                continue;
            }
            let line = line.split('#').next().unwrap_or_default().trim();
            // Формат hosts: `0.0.0.0 example.com` — имя всегда последнее.
            let Some(entry) = line.split_whitespace().next_back() else {
                continue;
            };
            match normalize(entry) {
                Some(Entry::Plain(name)) => {
                    list.plain.insert(name);
                }
                Some(Entry::Strict(name)) => {
                    list.strict.insert(name);
                }
                None => list.skipped += 1,
            }
        }
        list
    }

    /// Число записей.
    pub fn len(&self) -> usize {
        self.plain.len() + self.strict.len()
    }

    /// Список без записей.
    pub fn is_empty(&self) -> bool {
        self.plain.is_empty() && self.strict.is_empty()
    }

    /// Проверяет имя хоста; ожидается нижний регистр ASCII.
    pub fn contains(&self, host: &[u8]) -> bool {
        // Строгая запись сравнивается только с именем целиком.
        if self.strict.contains(host) {
            return true;
        }
        // Обычная — с именем и с каждым суффиксом по границам меток.
        let mut start = 0;
        loop {
            if self.plain.contains(&host[start..]) {
                return true;
            }
            match host[start..].iter().position(|&byte| byte == b'.') {
                Some(dot) => start += dot + 1,
                None => return false,
            }
        }
    }

    /// Проверяет имя хоста в любом регистре, с точкой на конце или без.
    pub fn contains_ignore_ascii_case(&self, host: &[u8]) -> bool {
        let host = host.strip_suffix(b".").unwrap_or(host);
        if host.len() > HOST_MAX {
            return false;
        }
        let mut lower = [0u8; HOST_MAX];
        lower[..host.len()].copy_from_slice(host);
        lower[..host.len()].make_ascii_lowercase();
        self.contains(&lower[..host.len()])
    }
}

/// Приводит запись к нижнему регистру и отбрасывает недопустимые.
fn normalize(entry: &str) -> Option<Entry> {
    let bytes = entry.as_bytes();
    let (strict, body) = match bytes.strip_prefix(b"^") {
        Some(rest) => (true, rest),
        None => (false, bytes),
    };
    // Полное доменное имя может заканчиваться точкой.
    let body = body.strip_suffix(b".").unwrap_or(body);
    let valid = !body.is_empty()
        && !body.starts_with(b".")
        && !body.windows(2).any(|pair| pair == b"..")
        && body.iter().all(|&byte| {
            byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-' || byte == b'_'
        });
    if !valid {
        return None;
    }
    let name: Box<[u8]> = body.to_ascii_lowercase().into();
    Some(if strict {
        Entry::Strict(name)
    } else {
        Entry::Plain(name)
    })
}
