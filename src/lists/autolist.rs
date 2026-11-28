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
        let mut state = State::default();
        let text = match std::fs::read(path) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(error),
        };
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
        Ok(Self {
            state: Mutex::new(state),
            path: Some(path.to_path_buf()),
        })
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
}
