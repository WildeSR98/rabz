//! Разбор подмножества TOML для файлов стратегий — без внешних библиотек.
//!
//! Поддержано то, что нужно файлу стратегии: комментарии; таблицы `[a.b]`;
//! массивы таблиц `[[a.b]]`; ключи без кавычек и в кавычках, в том числе
//! через точку; строки в двойных кавычках (с escape-последовательностями) и
//! буквальные в одинарных — в них удобно писать пути Windows; целые числа со
//! знаком и подчёркиваниями; `true` и `false`; массивы в одну и в несколько
//! строк с висячей запятой.
//!
//! Не поддержано и считается ошибкой: встроенные таблицы `{ … }`, многострочные
//! строки, дробные числа, даты.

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

/// Таблица TOML: именованные записи в порядке появления.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Table {
    entries: Vec<(String, Entry)>,
}

/// Ошибка разбора с номером строки.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "строка {}: {}", self.line, self.message)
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

    /// Записи таблицы в порядке появления.
    pub fn entries(&self) -> &[(String, Entry)] {
        &self.entries
    }

    /// Вложенная таблица по ключу, создающаяся при отсутствии.
    fn subtable(&mut self, key: &str) -> &mut Table {
        let position = match self.entries.iter().position(|(name, _)| name == key) {
            Some(position) => position,
            None => {
                self.entries
                    .push((key.to_owned(), Entry::Table(Table::default())));
                self.entries.len() - 1
            }
        };
        match &mut self.entries[position].1 {
            Entry::Table(table) => table,
            other => {
                *other = Entry::Table(Table::default());
                match other {
                    Entry::Table(table) => table,
                    _ => unreachable!("только что записана таблица"),
                }
            }
        }
    }

    fn insert(&mut self, key: String, entry: Entry) {
        if let Some(position) = self.entries.iter().position(|(name, _)| *name == key) {
            self.entries[position].1 = entry;
        } else {
            self.entries.push((key, entry));
        }
    }

    /// Вложенная таблица, создающаяся по пути `path`; `array` — последний
    /// элемент массива таблиц по этому пути (новый не добавляется).
    fn at(&mut self, path: &[String]) -> Option<&mut Table> {
        let mut table = self;
        for key in path {
            table = match table.entries.iter_mut().find(|(name, _)| name == key) {
                Some((_, Entry::Table(inner))) => inner,
                Some((_, Entry::Array(tables))) => tables.last_mut()?,
                _ => return None,
            };
        }
        Some(table)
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
    Parser {
        chars: text.chars().collect(),
        at: 0,
        line: 1,
    }
    .document()
}

struct Parser {
    chars: Vec<char>,
    at: usize,
    line: usize,
}

impl Parser {
    fn error(&self, message: impl Into<String>) -> ParseError {
        ParseError {
            line: self.line,
            message: message.into(),
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.at).copied()
    }

    fn next(&mut self) -> Option<char> {
        let ch = self.chars.get(self.at).copied()?;
        self.at += 1;
        if ch == '\n' {
            self.line += 1;
        }
        Some(ch)
    }

    fn eat(&mut self, wanted: char) -> bool {
        if self.peek() == Some(wanted) {
            self.next();
            true
        } else {
            false
        }
    }

    /// Пропускает пробелы, переводы строк и комментарии.
    fn skip_space(&mut self) {
        loop {
            match self.peek() {
                Some(' ' | '\t' | '\r' | '\n') => {
                    self.next();
                }
                Some('#') => {
                    while !matches!(self.peek(), None | Some('\n')) {
                        self.next();
                    }
                }
                _ => return,
            }
        }
    }

    /// Пропускает только пробелы и табуляции в строке.
    fn skip_inline(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\r')) {
            self.next();
        }
    }

    fn document(&mut self) -> Result<Table, ParseError> {
        let mut root = Table::default();
        let mut current: Vec<String> = Vec::new();
        loop {
            self.skip_space();
            match self.peek() {
                None => return Ok(root),
                Some('[') => {
                    self.next();
                    let array = self.eat('[');
                    let path = self.key_path(']')?;
                    self.skip_inline();
                    if !self.eat(']') {
                        return Err(self.error("ожидается «]» после заголовка таблицы"));
                    }
                    if array && !self.eat(']') {
                        return Err(self.error("ожидается «]]» после заголовка массива таблиц"));
                    }
                    self.define(&mut root, &path, array)?;
                    current = path;
                }
                Some(_) => {
                    let path = self.key_path('=')?;
                    self.skip_inline();
                    if !self.eat('=') {
                        return Err(self.error("ожидается «=» после ключа"));
                    }
                    self.skip_inline();
                    let value = self.value()?;
                    let table = root
                        .at(&current)
                        .ok_or_else(|| self.error("таблица не найдена"))?;
                    // Ключ через точку задаёт путь во вложенные таблицы: они создаются по ходу.
                    let (name, parents) =
                        path.split_last().ok_or_else(|| self.error("пустой ключ"))?;
                    let mut table = table;
                    for parent in parents {
                        table = table.subtable(parent);
                    }
                    table.insert(name.clone(), Entry::Value(value));
                    self.end_of_line()?;
                }
            }
        }
    }

    /// Создаёт таблицу по пути заголовка; для массива таблиц добавляет новый элемент.
    fn define(&mut self, root: &mut Table, path: &[String], array: bool) -> Result<(), ParseError> {
        let (name, parents) = path
            .split_last()
            .ok_or_else(|| self.error("пустой заголовок таблицы"))?;
        let parent = root
            .at(parents)
            .ok_or_else(|| self.error("родительская таблица не таблица"))?;
        if array {
            let entry = parent.entries.iter_mut().find(|(key, _)| key == name);
            match entry {
                Some((_, Entry::Array(tables))) => tables.push(Table::default()),
                None => parent
                    .entries
                    .push((name.clone(), Entry::Array(vec![Table::default()]))),
                Some(_) => {
                    return Err(self.error(format!("«{name}» уже определена не как массив таблиц")));
                }
            }
        } else {
            let exists = parent.entries.iter().any(|(key, _)| key == name);
            if !exists {
                parent
                    .entries
                    .push((name.clone(), Entry::Table(Table::default())));
            } else if parent.at(std::slice::from_ref(name)).is_none() {
                return Err(self.error(format!("«{name}» уже определена не как таблица")));
            }
        }
        Ok(())
    }

    /// Ключ или путь через точку до ограничителя `stop`.
    fn key_path(&mut self, stop: char) -> Result<Vec<String>, ParseError> {
        let mut path = Vec::new();
        loop {
            self.skip_inline();
            let key = self.key()?;
            path.push(key);
            self.skip_inline();
            if self.eat('.') {
                continue;
            }
            if self.peek() == Some(stop) {
                return Ok(path);
            }
            return Err(self.error("в ключе допустимы буквы, цифры, «_», «-» и кавычки"));
        }
    }

    fn key(&mut self) -> Result<String, ParseError> {
        match self.peek() {
            Some('"') => {
                self.next();
                self.basic_string()
            }
            Some('\'') => {
                self.next();
                self.literal_string('\'')
            }
            Some(ch) if is_bare(ch) => {
                let mut key = String::new();
                while self.peek().is_some_and(is_bare) {
                    key.push(self.next().expect("символ проверен"));
                }
                Ok(key)
            }
            _ => Err(self.error("ожидается ключ")),
        }
    }

    fn value(&mut self) -> Result<Value, ParseError> {
        match self.peek() {
            Some('"') => {
                self.next();
                self.basic_string().map(Value::Str)
            }
            Some('\'') => {
                self.next();
                self.literal_string('\'').map(Value::Str)
            }
            Some('[') => {
                self.next();
                let mut items = Vec::new();
                loop {
                    self.skip_space();
                    if self.eat(']') {
                        return Ok(Value::Array(items));
                    }
                    items.push(self.value()?);
                    self.skip_space();
                    if self.eat(',') {
                        continue;
                    }
                    self.skip_space();
                    if self.eat(']') {
                        return Ok(Value::Array(items));
                    }
                    return Err(self.error("в массиве между значениями нужна запятая"));
                }
            }
            Some(ch) if ch == '-' || ch == '+' || ch.is_ascii_alphanumeric() => {
                let mut text = String::new();
                while self.peek().is_some_and(|ch| {
                    ch.is_ascii_alphanumeric() || ch == '-' || ch == '+' || ch == '_'
                }) {
                    text.push(self.next().expect("символ проверен"));
                }
                let digits = text.replace('_', "");
                if digits == "true" {
                    return Ok(Value::Bool(true));
                }
                if digits == "false" {
                    return Ok(Value::Bool(false));
                }
                digits.parse::<i64>().map(Value::Int).map_err(|_| {
                    self.error(format!(
                        "не разобрать число «{text}»: дробные числа и даты не поддержаны"
                    ))
                })
            }
            Some(_) => Err(self.error(
                "неизвестное значение: встроенные таблицы и многострочные строки не поддержаны",
            )),
            None => Err(self.error("ожидается значение")),
        }
    }

    /// Строка в двойных кавычках с escape-последовательностями.
    fn basic_string(&mut self) -> Result<String, ParseError> {
        let mut text = String::new();
        loop {
            // Строка не может перейти на следующую строку.
            if self.peek().is_none_or(|ch| ch == '\n') {
                return Err(self.error("строка не закрыта"));
            }
            match self.next().expect("символ только что проверен") {
                '"' => return Ok(text),
                '\\' => match self.next() {
                    Some('b') => text.push('\u{8}'),
                    Some('t') => text.push('\t'),
                    Some('n') => text.push('\n'),
                    Some('f') => text.push('\u{c}'),
                    Some('r') => text.push('\r'),
                    Some('"') => text.push('"'),
                    Some('\\') => text.push('\\'),
                    Some('u') => text.push(self.unicode(4)?),
                    Some('U') => text.push(self.unicode(8)?),
                    _ => return Err(self.error("неизвестная escape-последовательность")),
                },
                ch => text.push(ch),
            }
        }
    }
    fn unicode(&mut self, digits: usize) -> Result<char, ParseError> {
        let mut code = 0u32;
        for _ in 0..digits {
            let ch = self
                .next()
                .ok_or_else(|| self.error("усечённая escape-последовательность"))?;
            let digit = ch
                .to_digit(16)
                .ok_or_else(|| self.error("в \\u нужны шестнадцатеричные цифры"))?;
            code = code * 16 + digit;
        }
        char::from_u32(code).ok_or_else(|| self.error("недопустимый код символа"))
    }

    /// Буквальная строка до `closing` без escape-последовательностей.
    fn literal_string(&mut self, closing: char) -> Result<String, ParseError> {
        let mut text = String::new();
        loop {
            // Строка не может перейти на следующую строку.
            if self.peek().is_none_or(|ch| ch == '\n') {
                return Err(self.error("строка не закрыта"));
            }
            let ch = self.next().expect("символ только что проверен");
            if ch == closing {
                return Ok(text);
            }
            text.push(ch);
        }
    }

    /// Конец строки: только пробелы и комментарий.
    fn end_of_line(&mut self) -> Result<(), ParseError> {
        self.skip_inline();
        if self.eat('#') {
            while !matches!(self.peek(), None | Some('\n')) {
                self.next();
            }
        }
        match self.peek() {
            None | Some('\n') => Ok(()),
            _ => Err(self.error("после значения ожидается конец строки")),
        }
    }
}

fn is_bare(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '-'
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
    fn errors_report_the_line() {
        for (text, line) in [
            ("a = 1\nb = \n", 2),
            ("a = [1, 2\n", 2),
            ("[x\ny = 1\n", 1),
            ("a = { b = 1 }\n", 1),
            ("a = 1.5\n", 1),
            ("a = \"unterminated\n", 1),
            ("a = 1 b = 2\n", 1),
        ] {
            let error = parse(text).unwrap_err();
            assert_eq!(error.line, line, "{text:?}");
        }
    }
}
