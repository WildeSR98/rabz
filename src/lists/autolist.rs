//! Автолист: хостлист, который детектор ведёт сам — добавляет имя хоста после
//! серии неудач и хранит запись бессрочно.
//!
//! Автолист общий для всех воркеров: имя добавляется одним, а читается всеми.
//! Каждая запись сразу дописывается в файл, поэтому переживает перезапуск.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use super::HostList;

/// Общий автолист.
pub struct AutoList {
    state: Mutex<State>,
    path: Option<PathBuf>,
}

#[derive(Default)]
struct State {
    /// Имена в порядке добавления, в нижнем регистре.
    names: Vec<Box<[u8]>>,
    /// Готовая структура для проверок; перестраивается при добавлении.
    list: HostList,
}

impl AutoList {
    /// Пустой автолист без файла: записи будут жить до остановки движка.
    pub fn empty() -> Self {
        Self {
            state: Mutex::new(State::default()),
            path: None,
        }
    }

    /// Читает автолист из файла в формате хостлиста; отсутствующий файл —
    /// пустой автолист, который будет создан при первой записи.
    pub fn load(path: &Path) -> std::io::Result<Self> {
        Ok(Self {
            state: Mutex::new(State::from_file(path)?),
            path: Some(path.to_path_buf()),
        })
    }

    /// Файл автолиста; `None` — автолист без файла.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Перечитывает файл автолиста: файл главнее памяти, так что правка руками
    /// подхватывается работающим движком. `Ok(Some((было, стало)))` — записи
    /// изменились; `Ok(None)` — в памяти то же, что в файле. Ошибка чтения
    /// оставляет всё как было.
    pub fn reload(&self) -> std::io::Result<Option<(usize, usize)>> {
        let Some(path) = &self.path else {
            return Ok(None);
        };
        // Чтение под замком: добавленная в этот момент запись не потеряется.
        let mut state = lock(&self.state);
        let fresh = State::from_file(path)?;
        if state.names == fresh.names {
            return Ok(None);
        }
        let counts = (state.names.len(), fresh.names.len());
        *state = fresh;
        Ok(Some(counts))
    }

    /// Хост есть в автолисте — с поддоменами, как в хостлисте.
    pub fn contains(&self, host: &[u8]) -> bool {
        lock(&self.state).list.contains_ignore_ascii_case(host)
    }

    /// Число записей.
    pub fn len(&self) -> usize {
        lock(&self.state).names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Добавляет имя хоста. `Ok(false)` — оно уже было.
    pub fn add(&self, host: &[u8]) -> std::io::Result<bool> {
        let mut state = lock(&self.state);
        let name: Box<[u8]> = host.to_ascii_lowercase().into();
        if state.list.contains_ignore_ascii_case(&name) {
            return Ok(false);
        }
        state.names.push(name.clone());
        state.rebuild();
        let Some(path) = &self.path else {
            return Ok(true);
        };
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        file.write_all(&name)?;
        file.write_all(b"\n")?;
        file.flush()?;
        Ok(true)
    }

    /// Записи для отчёта.
    pub fn names(&self) -> Vec<String> {
        lock(&self.state)
            .names
            .iter()
            .map(|name| String::from_utf8_lossy(name).into_owned())
            .collect()
    }
}

impl State {
    /// Записи файла автолиста; отсутствующий файл — пустой автолист.
    fn from_file(path: &Path) -> std::io::Result<Self> {
        let text = match std::fs::read(path) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(error),
        };
        let mut state = Self::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with(['#', ';', '/']) {
                continue;
            }
            state
                .names
                .push(line.to_ascii_lowercase().into_bytes().into_boxed_slice());
        }
        state.rebuild();
        Ok(state)
    }

    fn rebuild(&mut self) {
        let text: String = self
            .names
            .iter()
            .map(|name| String::from_utf8_lossy(name).into_owned())
            .collect::<Vec<_>>()
            .join("\n");
        self.list = HostList::from_text(&text);
    }
}

fn lock(mutex: &Mutex<State>) -> std::sync::MutexGuard<'_, State> {
    // Паника внутри не оставляет структуру полуписаной: все поля меняются целиком.
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rabz-autolist-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join(name)
    }

    #[test]
    fn hosts_are_added_once_and_survive_reload() {
        let path = temp_file("list-auto.txt");
        let _ = std::fs::remove_file(&path);
        let list = AutoList::load(&path).unwrap();
        assert_eq!(list.len(), 0);
        assert!(!list.contains(b"example.com"));
        assert!(list.add(b"Example.COM").unwrap());
        assert!(!list.add(b"example.com").unwrap());
        assert!(list.add(b"www.other.net").unwrap());
        // Запись покрывает и поддомены.
        assert!(list.contains(b"api.example.com"));
        assert!(!list.contains(b"notexample.com"));

        let reloaded = AutoList::load(&path).unwrap();
        assert_eq!(reloaded.len(), 2);
        assert!(reloaded.contains(b"example.com"));
        assert!(reloaded.contains(b"cdn.www.other.net"));
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "example.com\nwww.other.net\n"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn list_without_file_keeps_names_in_memory() {
        let list = AutoList::empty();
        assert!(list.add(b"example.com").unwrap());
        assert_eq!(list.len(), 1);
        assert!(list.contains(b"example.com"));
        assert_eq!(list.names(), ["example.com"]);
    }

    #[test]
    fn comments_in_file_are_skipped() {
        let path = temp_file("with-comments.txt");
        std::fs::write(&path, "# комментарий\n; тоже\nexample.com\n\n").unwrap();
        let list = AutoList::load(&path).unwrap();
        assert_eq!(list.len(), 1);
        assert!(list.contains(b"example.com"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn file_wins_over_memory() {
        let path = temp_file("hand-edit.txt");
        std::fs::write(&path, "example.com\n").unwrap();
        let list = AutoList::load(&path).unwrap();
        assert_eq!(list.path(), Some(path.as_path()));
        assert_eq!(list.reload().unwrap(), None);
        // Правка руками при работающем движке: одна запись ушла, другая пришла.
        std::fs::write(&path, "other.net\n").unwrap();
        assert_eq!(list.reload().unwrap(), Some((1, 1)));
        assert!(list.contains(b"other.net"));
        assert!(!list.contains(b"example.com"));
        assert_eq!(list.names(), ["other.net"]);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn own_add_is_not_a_change_for_reload() {
        let path = temp_file("own-add.txt");
        let _ = std::fs::remove_file(&path);
        let list = AutoList::load(&path).unwrap();
        assert!(list.add(b"example.com").unwrap());
        // Файл изменился — но это запись самого движка, в памяти то же самое.
        assert_eq!(list.reload().unwrap(), None);
        assert_eq!(list.len(), 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn list_without_file_reloads_to_nothing() {
        let list = AutoList::empty();
        assert_eq!(list.path(), None);
        assert_eq!(list.reload().unwrap(), None);
    }
}
