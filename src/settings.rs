//! Настройки движка: файл `rabz.toml` с тем, что общее для консоли, тестера и службы.
//!
//! Три пункта — активная стратегия, папка листов и уровень журнала. Ключи запуска
//! задают то же самое и сильнее файла. Значения файла считаются от его папки,
//! ключи — от рабочей папки. Параметры профиля в ключах (`--hostlist`, `--fake`
//! и другие) — тоже ключи: с ними стратегия из файла не берётся.
//!
//! ```toml
//! strategy = "strategies/zapret-discord-youtube-1.10.4.toml"
//! lists = "lists"
//! log = "info"
//! ```
//!
//! Файл ищется там, где указал `--settings`; без ключа — `rabz.toml` рядом с
//! `rabz.exe`, затем в рабочей папке. Нет файла нигде — работают умолчания:
//! уровень `info`, папка листов — `lists` от `base` стратегии, стратегию задаёт
//! только ключ `--strategy`.

use std::path::{Path, PathBuf};

use crate::toml::{Entry, Table, Value};

/// Имя файла настроек.
pub const FILE_NAME: &str = "rabz.toml";

/// Уровень журнала.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Только ошибки и итог работы.
    Error,
    /// Ещё запуск стратегии, события автолиста. Уровень по умолчанию.
    #[default]
    Info,
    /// Ещё строка состояния каждые 5 секунд.
    Debug,
}

impl Level {
    /// Уровень по имени, в любом регистре.
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "error" => Some(Self::Error),
            "info" => Some(Self::Info),
            "debug" => Some(Self::Debug),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Info => "info",
            Self::Debug => "debug",
        }
    }
}

/// Настройки движка.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// Папка, от которой считаются значения файла: папка `rabz.toml`, а без
    /// файла — рабочая папка.
    pub dir: PathBuf,
    /// Прочитанный файл; `None` — файла не было.
    pub file: Option<PathBuf>,
    /// Активная стратегия.
    pub strategy: Option<PathBuf>,
    /// Папка листов; `None` — берётся `lists` от `base` стратегии.
    pub lists: Option<PathBuf>,
    /// Уровень журнала.
    pub level: Level,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            dir: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            file: None,
            strategy: None,
            lists: None,
            level: Level::Info,
        }
    }
}

impl Settings {
    /// Ищет и читает файл настроек: заданный ключом — обязательно, иначе
    /// `rabz.toml` рядом с исполняемым файлом, затем в рабочей папке.
    pub fn find(explicit: Option<&Path>) -> Result<Self, String> {
        let near_exe = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|dir| dir.join(FILE_NAME)));
        Self::find_in(explicit, near_exe, Path::new(FILE_NAME))
    }

    /// То же с заданными местами поиска: `near_exe` — файл рядом с программой,
    /// `in_work_dir` — в рабочей папке.
    pub fn find_in(
        explicit: Option<&Path>,
        near_exe: Option<PathBuf>,
        in_work_dir: &Path,
    ) -> Result<Self, String> {
        if let Some(path) = explicit {
            return Self::load(path);
        }
        [near_exe, Some(in_work_dir.to_path_buf())]
            .into_iter()
            .flatten()
            .find(|path| path.is_file())
            .map_or_else(|| Ok(Self::default()), |path| Self::load(&path))
    }

    /// Читает файл настроек.
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|error| {
            format!("не удалось прочитать настройки {}: {error}", path.display())
        })?;
        let here = Self::default().dir;
        let full = if path.is_absolute() {
            path.to_path_buf()
        } else {
            here.join(path)
        };
        let dir = full
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(&here)
            .to_path_buf();
        let mut settings = Self::parse(&text, &dir)?;
        settings.file = Some(plain(full));
        Ok(settings)
    }

    /// Разбирает текст файла; `dir` — папка, от которой считаются пути.
    pub fn parse(text: &str, dir: &Path) -> Result<Self, String> {
        let root: Table =
            crate::toml::parse(text).map_err(|error| format!("файл настроек: {error}"))?;
        let path = |key: &str| -> Result<Option<PathBuf>, String> {
            match root.get(key) {
                None => Ok(None),
                Some(Entry::Value(Value::Str(text))) if !text.trim().is_empty() => {
                    Ok(Some(dir.join(text.trim())))
                }
                Some(Entry::Value(Value::Str(_))) => {
                    Err(format!("файл настроек: «{key}» не может быть пустым"))
                }
                Some(_) => Err(format!(
                    "файл настроек: «{key}» должен быть путём в кавычках"
                )),
            }
        };
        let level = match root.get("log") {
            None => Level::Info,
            Some(Entry::Value(Value::Str(text))) => Level::parse(text).ok_or_else(|| {
                format!("файл настроек: уровень журнала «{text}» неизвестен: error, info или debug")
            })?,
            Some(_) => {
                return Err(
                    "файл настроек: «log» должен быть словом в кавычках: error, info или debug"
                        .to_owned(),
                );
            }
        };
        let strategy = path("strategy")?;
        let lists = path("lists")?;
        if let Some((key, _)) = root
            .entries()
            .iter()
            .find(|(key, _)| !matches!(key.as_str(), "strategy" | "lists" | "log"))
        {
            return Err(format!(
                "файл настроек: неизвестный пункт «{key}»: есть только strategy, lists и log"
            ));
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            file: None,
            strategy,
            lists,
            level,
        })
    }
}

/// Путь без префикса `\\?\`, который добавляет `canonicalize`.
fn plain(path: PathBuf) -> PathBuf {
    let text = path.to_string_lossy().into_owned();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    match text.strip_prefix(r"\\?\") {
        Some(rest) => PathBuf::from(rest),
        None => path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> PathBuf {
        PathBuf::from(r"C:\rabz")
    }

    #[test]
    fn three_settings_are_read_relative_to_the_file() {
        let settings = Settings::parse(
            "# комментарий\n\
             strategy = 'strategies/general.toml'\n\
             lists = \"lists\"\n\
             log = \"DEBUG\"\n",
            &dir(),
        )
        .unwrap();
        assert_eq!(
            settings.strategy,
            Some(dir().join("strategies").join("general.toml"))
        );
        assert_eq!(settings.lists, Some(dir().join("lists")));
        assert_eq!(settings.level, Level::Debug);
        assert_eq!(settings.dir, dir());
        assert_eq!(settings.file, None);
    }

    #[test]
    fn missing_keys_take_defaults() {
        let settings = Settings::parse("", &dir()).unwrap();
        assert_eq!(settings.strategy, None);
        assert_eq!(settings.lists, None);
        assert_eq!(settings.level, Level::Info);
        assert_eq!(Settings::default().level, Level::Info);
    }

    #[test]
    fn levels_are_named_in_any_case() {
        assert_eq!(Level::parse("ERROR"), Some(Level::Error));
        assert_eq!(Level::parse(" info "), Some(Level::Info));
        assert_eq!(Level::parse("debug"), Some(Level::Debug));
        assert_eq!(Level::Debug.as_str(), "debug");
        assert!(Level::parse("trace").is_none());
        assert!(Level::parse("").is_none());
        // Порядок уровней: ошибки — самое важное, отладка — самое разговорчивое.
        assert!(Level::Error < Level::Info && Level::Info < Level::Debug);
    }

    #[test]
    fn mistakes_are_errors_that_name_the_setting() {
        let error = |text: &str| Settings::parse(text, &dir()).err().unwrap_or_default();
        assert!(
            error("strategie = \"a.toml\"\n")
                .contains("неизвестный пункт «strategie»: есть только strategy, lists и log")
        );
        assert!(error("strategy = 7\n").contains("«strategy» должен быть путём в кавычках"));
        assert!(error("lists = [\"lists\"]\n").contains("«lists» должен быть путём в кавычках"));
        assert!(error("log = 3\n").contains("«log» должен быть словом в кавычках"));
        assert!(error("log = \"verbose\"\n").contains("error, info или debug"));
        assert!(error("strategy = \"\"\n").contains("«strategy» не может быть пустым"));
        assert!(error("lists = \"  \"\n").contains("«lists» не может быть пустым"));
        assert!(error("[strategy]\nx = 1\n").contains("«strategy» должен быть путём в кавычках"));
        assert!(error("strategy = \n").contains("файл настроек: строка"));
    }

    #[test]
    fn the_file_is_found_next_to_the_program_then_in_the_work_dir() {
        let root = std::env::temp_dir().join(format!("rabz-settings-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (exe_dir, work) = (root.join("exe"), root.join("work"));
        std::fs::create_dir_all(&exe_dir).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        let file = |dir: &Path| dir.join(FILE_NAME);

        // Нет файла нигде — умолчания.
        let none = Settings::find_in(None, Some(file(&exe_dir)), &file(&work)).unwrap();
        assert_eq!(none.file, None);
        assert_eq!(none.level, Level::Info);

        // Файл в рабочей папке.
        std::fs::write(file(&work), "log = \"error\"\n").unwrap();
        let from_work = Settings::find_in(None, None, &file(&work)).unwrap();
        assert_eq!(from_work.file, Some(file(&work)));
        assert_eq!(from_work.level, Level::Error);
        assert_eq!(from_work.dir, work);

        // Файл рядом с программой сильнее; заданный ключом — сильнее обоих.
        std::fs::write(file(&exe_dir), "log = \"debug\"\n").unwrap();
        let from_exe = Settings::find_in(None, Some(file(&exe_dir)), &file(&work)).unwrap();
        assert_eq!(from_exe.level, Level::Debug);
        let chosen = root.join("chosen.toml");
        std::fs::write(&chosen, "strategy = \"s.toml\"\n").unwrap();
        let explicit =
            Settings::find_in(Some(&chosen), Some(file(&exe_dir)), &file(&work)).unwrap();
        assert_eq!(explicit.file, Some(chosen.clone()));
        assert_eq!(explicit.strategy, Some(root.join("s.toml")));
        assert_eq!(explicit.level, Level::Info);

        // Заданный ключом файл обязан существовать и быть исправным.
        assert!(Settings::find_in(Some(&root.join("no-such.toml")), None, &file(&work)).is_err());
        std::fs::write(&chosen, "log = 1\n").unwrap();
        assert!(Settings::load(&chosen).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_missing_listed_file_is_reported_not_hidden() {
        // Ссылка на стратегию, которой нет, — ошибка загрузки стратегии, не настроек.
        let settings = Settings::parse("strategy = \"absent.toml\"\n", &dir()).unwrap();
        assert_eq!(settings.strategy, Some(dir().join("absent.toml")));
        assert!(crate::strategy::Strategy::load(&dir().join("absent.toml"), None).is_err());
    }
}
