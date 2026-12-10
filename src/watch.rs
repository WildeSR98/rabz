//! Слежение за файлами листов: работающий движок сам замечает изменение и
//! перечитывает лист — как оригинал, которому для этого не нужен перезапуск.
//!
//! Файл узнаётся по времени изменения и размеру; содержимое не читается и не
//! хешируется — листы весят мегабайты, а проверка идёт всё время работы.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Как файл выглядит в момент проверки. `None` — файла нет.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Look {
    modified: Option<SystemTime>,
    len: u64,
}

fn look(path: &Path) -> Option<Look> {
    let meta = std::fs::metadata(path).ok()?;
    Some(Look {
        modified: meta.modified().ok(),
        len: meta.len(),
    })
}

/// Следит за файлами: [`Watch::tick`] возвращает те, что изменились.
///
/// Проверка — раз в секунду, поэтому меняющийся файл успевает либо дописаться,
/// либо замениться целиком, прежде чем его прочтут: изменение берётся в работу,
/// только если две проверки подряд видят файл одинаковым.
#[derive(Debug)]
pub struct Watch {
    files: Vec<File>,
}

#[derive(Debug)]
struct File {
    path: PathBuf,
    /// Вид, взятый в работу: прочитан при старте или при прошлом изменении.
    taken: Option<Look>,
    /// Вид на прошлой проверке.
    seen: Option<Look>,
}

impl Watch {
    /// Запоминает текущий вид файлов: он прочитан при старте движка.
    pub fn new(paths: Vec<PathBuf>) -> Self {
        let files = paths
            .into_iter()
            .map(|path| {
                let seen = look(&path);
                File {
                    path,
                    taken: seen,
                    seen,
                }
            })
            .collect();
        Self { files }
    }

    /// Файлы, которые изменились с прошлого вызова и на двух проверках подряд
    /// выглядели одинаково. Вызывать раз в секунду.
    pub fn tick(&mut self) -> Vec<PathBuf> {
        let mut changed = Vec::new();
        for file in &mut self.files {
            let now = look(&file.path);
            if now == file.seen && now != file.taken {
                file.taken = now;
                changed.push(file.path.clone());
            }
            file.seen = now;
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rabz-watch-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Записывает файл нужной длины: две записи подряд ложатся в один и тот же
    /// момент времени, так что время изменения их не различает — различает размер.
    fn write(path: &Path, len: usize) {
        std::fs::write(path, "x".repeat(len)).unwrap();
    }

    #[test]
    fn unchanged_file_is_not_reported() {
        let dir = temp_dir("unchanged");
        let path = dir.join("list.txt");
        write(&path, 3);
        let mut watch = Watch::new(vec![path.clone()]);
        assert!(watch.tick().is_empty());
        assert!(watch.tick().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn edit_is_reported_once_it_settles() {
        let dir = temp_dir("edit");
        let path = dir.join("list.txt");
        write(&path, 3);
        let mut watch = Watch::new(vec![path.clone()]);
        write(&path, 5);
        // Первая проверка только замечает изменение.
        assert!(watch.tick().is_empty());
        assert_eq!(watch.tick(), std::slice::from_ref(&path));
        assert!(watch.tick().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_that_keeps_changing_waits() {
        let dir = temp_dir("busy");
        let path = dir.join("list.txt");
        write(&path, 3);
        let mut watch = Watch::new(vec![path.clone()]);
        write(&path, 5);
        assert!(watch.tick().is_empty());
        write(&path, 7);
        assert!(watch.tick().is_empty());
        assert_eq!(watch.tick(), std::slice::from_ref(&path));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn appearing_and_deleted_files_are_reported() {
        let dir = temp_dir("appear");
        let path = dir.join("list-auto.txt");
        let mut watch = Watch::new(vec![path.clone()]);
        assert!(watch.tick().is_empty());
        write(&path, 3);
        assert!(watch.tick().is_empty());
        assert_eq!(watch.tick(), std::slice::from_ref(&path));
        std::fs::remove_file(&path).unwrap();
        assert!(watch.tick().is_empty());
        assert_eq!(watch.tick(), std::slice::from_ref(&path));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn each_file_is_reported_on_its_own() {
        let dir = temp_dir("several");
        let (one, other) = (dir.join("one.txt"), dir.join("two.txt"));
        write(&one, 3);
        write(&other, 3);
        let mut watch = Watch::new(vec![one.clone(), other.clone()]);
        write(&other, 5);
        assert!(watch.tick().is_empty());
        assert_eq!(watch.tick(), std::slice::from_ref(&other));
        write(&one, 5);
        write(&other, 7);
        assert!(watch.tick().is_empty());
        let changed = watch.tick();
        assert_eq!(changed.len(), 2);
        assert!(changed.contains(&one) && changed.contains(&other));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
