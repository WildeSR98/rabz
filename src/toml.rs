//! Разбор файла стратегии: TOML через крейт `toml`, приведённый к типам движка.
//!
//! Крейт понимает весь TOML — комментарии, таблицы, массивы таблиц, ключи в
//! кавычках и через точку, любые строки и массивы, встроенные таблицы. Движку
//! нужно немного: таблицы, массивы таблиц, строки, целые и логические значения
//! и их массивы. Дробные числа и даты в типы движка не укладываются и считаются
//! ошибкой — в файлах стратегий их нет.

use std::fmt;

/// Значение файла: строка, целое, логическое или массив значений.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Str(String),
    Int(i64),
    Bool(bool),
    Array(Vec<Value>),
}

/// Запись таблицы: одиночное значение, вложенная таблица или массив таблиц.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    Value(Value),
    Table(Table),
    Array(Vec<Table>),
}

/// Таблица TOML: именованные записи в порядке ключей.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Table {
    entries: Vec<(String, Entry)>,
}

/// Ошибка разбора с номером строки; `line` равна нулю, когда строка неизвестна.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            write!(f, "{}", self.message)
        } else {
            write!(f, "строка {}: {}", self.line, self.message)
        }
    }
}

impl std::error::Error for ParseError {}

impl Table {
    /// Запись по ключу.
    pub fn get(&self, key: &str) -> Option<&Entry> {
        self.entries
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, entry)| entry)
    }

    /// Вложенная таблица по ключу.
    pub fn table(&self, key: &str) -> Option<&Table> {
        match self.get(key)? {
            Entry::Table(table) => Some(table),
            _ => None,
        }
    }

    /// Массив таблиц по ключу.
    pub fn tables(&self, key: &str) -> &[Table] {
        match self.get(key) {
            Some(Entry::Array(tables)) => tables,
            _ => &[],
        }
    }

    /// Записи таблицы в порядке ключей.
    pub fn entries(&self) -> &[(String, Entry)] {
        &self.entries
    }
}

impl Entry {
    pub fn as_value(&self) -> Option<&Value> {
        match self {
            Entry::Value(value) => Some(value),
            _ => None,
        }
    }
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(text) => Some(text),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }
}

/// Разбирает весь текст.
pub fn parse(text: &str) -> Result<Table, ParseError> {
    let root: toml::Table = text.parse().map_err(|error: toml::de::Error| ParseError {
        line: error.span().map_or(0, |span| line_at(text, span.start)),
        message: error.message().to_owned(),
    })?;
    let mut path = String::new();
    convert(&root, &mut path)
}

/// Номер строки по смещению байта в тексте.
fn line_at(text: &str, at: usize) -> usize {
    text[..at.min(text.len())]
        .bytes()
        .filter(|&byte| byte == b'\n')
        .count()
        + 1
}

/// Перекладывает таблицу крейта в таблицу движка; `path` — путь к ней для ошибки.
fn convert(source: &toml::Table, path: &mut String) -> Result<Table, ParseError> {
    let mut table = Table::default();
    for (key, value) in source {
        let mark = path.len();
        if !path.is_empty() {
            path.push('.');
        }
        path.push_str(key);
        let entry = match value {
            toml::Value::Table(inner) => Entry::Table(convert(inner, path)?),
            toml::Value::Array(items)
                if !items.is_empty() && items.iter().all(|item| item.is_table()) =>
            {
                // Массив таблиц: пустой массив остаётся пустым массивом значений.
                let mut tables = Vec::with_capacity(items.len());
                for item in items {
                    tables.push(convert(item.as_table().expect("проверено is_table"), path)?);
                }
                Entry::Array(tables)
            }
            toml::Value::Array(items) => Entry::Value(Value::Array(
                items
                    .iter()
                    .map(|item| scalar(item, path))
                    .collect::<Result<_, _>>()?,
            )),
            plain => Entry::Value(scalar(plain, path)?),
        };
        path.truncate(mark);
        table.entries.push((key.clone(), entry));
    }
    Ok(table)
}

fn scalar(value: &toml::Value, path: &str) -> Result<Value, ParseError> {
    match value {
        toml::Value::String(text) => Ok(Value::Str(text.clone())),
        toml::Value::Integer(number) => Ok(Value::Int(*number)),
        toml::Value::Boolean(flag) => Ok(Value::Bool(*flag)),
        toml::Value::Float(_) | toml::Value::Datetime(_) => Err(ParseError {
            line: 0,
            message: format!("«{path}»: дробные числа и даты не поддержаны"),
        }),
        toml::Value::Array(_) | toml::Value::Table(_) => Err(ParseError {
            line: 0,
            message: format!("«{path}»: вложенные массивы и таблицы внутри массива не поддержаны"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_ok(text: &str) -> Table {
        parse(text).unwrap()
    }

    #[test]
    fn reads_strategy_like_document() {
        let root = parse_ok(
            r#"
# комментарий
name = "стратегия"   # ещё один
[files]
base = 'E:\Новая папка\bin'

[[profile]]
name = "quic"
proto = "udp"
ports = [443, "19294-19344",
         "50000-50100",]
repeats = 1_024
flag = true

[profile.desync]
fake-quic = ["a.bin"]
cutoff = "n4"

[[profile]]
name = "second"
ports = []
flag = false
"#,
        );
        assert_eq!(
            root.get("name"),
            Some(&Entry::Value(Value::Str("стратегия".to_owned())))
        );
        assert_eq!(
            root.table("files")
                .unwrap()
                .get("base")
                .unwrap()
                .as_value()
                .unwrap()
                .as_str(),
            Some(r"E:\Новая папка\bin")
        );
        let profiles = root.tables("profile");
        assert_eq!(profiles.len(), 2);
        assert_eq!(
            profiles[0]
                .get("ports")
                .unwrap()
                .as_value()
                .unwrap()
                .as_array()
                .unwrap(),
            &[
                Value::Int(443),
                Value::Str("19294-19344".to_owned()),
                Value::Str("50000-50100".to_owned())
            ]
        );
        assert_eq!(
            profiles[0]
                .get("repeats")
                .unwrap()
                .as_value()
                .unwrap()
                .as_int(),
            Some(1024)
        );
        assert_eq!(
            profiles[0]
                .get("flag")
                .unwrap()
                .as_value()
                .unwrap()
                .as_bool(),
            Some(true)
        );
        assert_eq!(
            profiles[1]
                .get("flag")
                .unwrap()
                .as_value()
                .unwrap()
                .as_bool(),
            Some(false)
        );
        assert_eq!(
            profiles[1]
                .get("ports")
                .unwrap()
                .as_value()
                .unwrap()
                .as_array()
                .unwrap(),
            &[]
        );
        let desync = profiles[0].table("desync").unwrap();
        assert_eq!(
            desync.get("cutoff").unwrap().as_value().unwrap().as_str(),
            Some("n4")
        );
        assert!(profiles[1].table("desync").is_none());
    }

    #[test]
    fn strings_and_escapes() {
        let root = parse_ok(
            "a = \"x\\ty\\\"z\\\\\"\nb = 'C:\\raw\\path'\nc = \"\\u0041?\"\nd = -7\ne = \"q.r\"\nf.g = 1\n",
        );
        let value = |key: &str| {
            root.get(key)
                .and_then(Entry::as_value)
                .unwrap()
                .as_str()
                .unwrap()
        };
        assert_eq!(value("a"), "x\ty\"z\\");
        assert_eq!(value("b"), "C:\\raw\\path");
        assert_eq!(value("c"), "\u{41}?");
        assert_eq!(
            root.get("d").unwrap().as_value().unwrap().as_int(),
            Some(-7)
        );
        assert_eq!(
            root.get("e").unwrap().as_value().unwrap().as_str(),
            Some("q.r")
        );
        assert_eq!(
            root.table("f")
                .unwrap()
                .get("g")
                .unwrap()
                .as_value()
                .unwrap()
                .as_int(),
            Some(1)
        );
    }

    #[test]
    fn full_toml_now_works() {
        // Что собственный разбор не поддерживал: встроенные таблицы, многострочные
        // строки, ключи в кавычках с точкой внутри, знак «плюс» у числа.
        let root = parse_ok(
            "[a]\nb = { c = 1, d = \"два\" }\ne = '''строка\n  на двух строках'''\n\"g.h\" = 3\ni = +9\n",
        );
        let a = root.table("a").unwrap();
        assert_eq!(
            a.table("b")
                .unwrap()
                .get("d")
                .unwrap()
                .as_value()
                .unwrap()
                .as_str(),
            Some("два")
        );
        assert_eq!(
            a.get("e").unwrap().as_value().unwrap().as_str(),
            Some("строка\n  на двух строках")
        );
        assert_eq!(a.get("g.h").unwrap().as_value().unwrap().as_int(), Some(3));
        assert_eq!(a.get("i").unwrap().as_value().unwrap().as_int(), Some(9));
    }

    #[test]
    fn errors_report_the_line() {
        // Незакрытый массив крейт отмечает там, где тот начался.
        for (text, line) in [
            ("a = 1\nb = \n", 2),
            ("a = [1, 2\n", 1),
            ("[x\ny = 1\n", 1),
            ("a = \"unterminated\n", 1),
            ("a = 1 b = 2\n", 1),
        ] {
            let error = parse(text).unwrap_err();
            assert_eq!(error.line, line, "{text:?}");
            assert!(error.to_string().starts_with(&format!("строка {line}: ")));
        }
    }

    #[test]
    fn unsupported_types_are_errors_with_their_path() {
        let error = parse("[a.b]\nc = 1.5\n").unwrap_err();
        assert_eq!(error.line, 0);
        assert_eq!(error.message, "«a.b.c»: дробные числа и даты не поддержаны");
        assert!(parse("x = 1979-05-27\n").is_err());
        assert!(parse("x = [ [1] ]\n").is_err());
        assert!(parse("x = [ 1, { y = 2 } ]\n").is_err());
        assert_eq!(error.to_string(), error.message);
    }
}
