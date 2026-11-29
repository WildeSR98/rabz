//! Тестер стратегий: перебирает стратегии по списку целей и выдаёт таблицу
//! «цель × стратегия»: строки — цели, колонки — варианты (без движка, стратегия
//! целиком, при `--profiles` каждый профиль отдельно). Каждая стратегия
//! запускается целиком, цели пробуются из этой же машины, затем стратегия
//! останавливается.
//!
//! Пробы делает системный `curl.exe` (HTTPS) и `ping.exe`; своих сетевых
//! зависимостей у движка нет. В curl 8.8.0 — а это системный curl Windows Server
//! 2025 и Windows 11 24H2 первой сборки — итог пробы через `-w` обрывает
//! HTTPS-запрос с кодом 43; такой curl распознаётся по первой же пробе и дальше
//! работает без `-w`, по одному коду завершения.

use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use crate::app::{self, Output};
use crate::config::Config;
use crate::engine::Engine;
use crate::strategy::Strategy;

/// Цель проверки.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub name: String,
    pub kind: TargetKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetKind {
    /// Адрес: страница должна открыться.
    Url(String),
    /// Хост должен отвечать на эхо-запрос.
    Ping(String),
}

/// Читает список целей в формате `utils\targets.txt` запрета:
/// `Имя = "https://host..."` или `Имя = "PING:1.2.3.4"`; `#` — комментарий.
pub fn read_targets(text: &str) -> Result<Vec<Target>, String> {
    let mut targets = Vec::new();
    for (number, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            return Err(format!("строка {number}: ожидается «Имя = \"…\"»"));
        };
        let name = name.trim();
        let value = value.trim().trim_matches('"');
        if name.is_empty() || value.is_empty() {
            return Err(format!("строка {number}: ожидается «Имя = \"…\"»"));
        }
        let kind = match value.strip_prefix("PING:") {
            Some(host) => TargetKind::Ping(host.trim().to_owned()),
            None => TargetKind::Url(value.to_owned()),
        };
        targets.push(Target {
            name: name.to_owned(),
            kind,
        });
    }
    if targets.is_empty() {
        return Err("список целей пуст".to_owned());
    }
    Ok(targets)
}

/// Результат проверок одной цели.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cell {
    pub ok: usize,
    pub total: usize,
    /// Медиана времени рукопожатия успешных проб, миллисекунды.
    pub tls_ms: Option<u64>,
}

impl std::fmt::Display for Cell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.ok, self.tls_ms) {
            (0, _) => write!(f, "0/{}", self.total),
            (ok, Some(ms)) => write!(f, "{ok}/{} {ms} мс", self.total),
            (ok, None) => write!(f, "{ok}/{}", self.total),
        }
    }
}

/// Настройки тестера.
pub struct Settings {
    /// Файлы стратегий; каждая проверяется отдельной колонкой таблицы.
    pub strategies: Vec<PathBuf>,
    /// Папка листов движка; `None` — `lists` от `base` каждой стратегии.
    pub lists: Option<PathBuf>,
    /// Настройки движка.
    pub cfg: Config,
    /// Проб на цель.
    pub attempts: usize,
    /// Секунд на пробу.
    pub timeout: u64,
    /// Путь к `curl.exe`.
    pub curl: PathBuf,
    /// Добавить колонку «без движка».
    pub baseline: bool,
    /// Добавить колонку на каждый профиль стратегий.
    pub profiles: bool,
}

/// Вариант проверки: колонка таблицы.
struct Row {
    label: String,
    cells: Vec<Cell>,
    /// Сколько фейков и разрезов отправил движок за колонку.
    fakes: u64,
    splits: u64,
    held: u64,
    assembled: u64,
    autolist: u64,
}

/// Ширина текста в колонках консоли: по знакам, не по байтам.
fn chars(text: &str) -> usize {
    text.chars().count()
}

/// Системный `curl.exe`, которым делаются пробы.
struct Curl {
    path: PathBuf,
    /// Умеет ли этот curl печатать итог пробы через `-w`. В curl 8.8.0 — он в
    /// Windows Server 2025 и в Windows 11 24H2 первой сборки — `-w` обрывает
    /// каждый HTTPS-запрос с кодом 43, не дойдя до ответа (известная ошибка
    /// curl № 13845, исправлена в следующих версиях). Такой curl распознаётся
    /// по первой же пробе и дальше запускается без `-w`.
    writeout: std::cell::Cell<bool>,
}

impl Curl {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            writeout: std::cell::Cell::new(true),
        }
    }
}

/// Проводит проверки и печатает таблицу.
pub fn run(settings: Settings, targets: Vec<Target>, output: &Output) -> Result<(), String> {
    let names: Vec<String> = targets.iter().map(|target| target.name.clone()).collect();
    let mut rows: Vec<Row> = Vec::new();
    let curl = Curl::new(settings.curl.clone());
    let mut noted = false;

    if settings.baseline {
        output.line("проверка без движка ...");
        let cells = probe_all(&targets, settings.attempts, settings.timeout, &curl);
        note_broken_writeout(&curl, &mut noted, output);
        rows.push(Row {
            label: "без движка".to_owned(),
            cells,
            fakes: 0,
            splits: 0,
            held: 0,
            assembled: 0,
            autolist: 0,
        });
    }

    for path in &settings.strategies {
        let strategy = Strategy::load(path, settings.lists.as_deref())?;
        let strategy = Arc::new(strategy);
        output.line(format!("проверка стратегии «{}» ...", strategy.name));
        let mut variants: Vec<(String, Strategy)> =
            vec![(strategy.name.clone(), (*strategy).clone())];
        if settings.profiles {
            for profile in &strategy.profiles {
                let mut single = (*strategy).clone();
                single.profiles = vec![profile.clone()];
                variants.push((format!("профиль {}", profile.name), single));
            }
        }
        for (label, variant) in variants {
            let autolist = app::load_autolist(&variant)?;
            let cfg = Config {
                capture: variant.capture(),
                ..settings.cfg.clone()
            };
            let engine = Engine::start(
                cfg,
                Arc::new(variant.clone()),
                autolist,
                output.clone().sink(),
            )
            .map_err(|error| error.to_string())?;
            // Драйвер ставится при первом вызове: даём ему время до первой пробы.
            std::thread::sleep(Duration::from_millis(700));
            let cells = probe_all(&targets, settings.attempts, settings.timeout, &curl);
            note_broken_writeout(&curl, &mut noted, output);
            engine.request_stop();
            let outcome = engine.wait();
            let totals = outcome.totals();
            if let Some(error) = outcome.error {
                return Err(error);
            }
            rows.push(Row {
                label,
                cells,
                fakes: totals.fakes,
                splits: totals.splits,
                held: totals.held,
                assembled: totals.assembled,
                autolist: totals.autolist,
            });
        }
    }

    let (lines, label_column) = table(&names, &rows);
    output.line("");
    for line in &lines {
        output.line(line.clone());
    }
    output.line("");
    output.line("на колонку (фейки / разрезы / задержано / собрано / автолист):");
    for row in &rows {
        output.line(format!(
            "  {:<label_column$} {} / {} / {} / {} / {}",
            row.label, row.fakes, row.splits, row.held, row.assembled, row.autolist
        ));
    }
    Ok(())
}

/// Строки таблицы «цель × стратегия» и ширина самой длинной подписи колонки.
///
/// Ширина колонки — самая длинная из подписи и её ячеек; ячейки сначала
/// превращаются в текст: заполнение формата не действует на свой Display.
fn table(names: &[String], rows: &[Row]) -> (Vec<String>, usize) {
    let label_width = names
        .iter()
        .map(|name| chars(name))
        .chain([5])
        .max()
        .unwrap_or(5)
        + 2;
    let widths: Vec<usize> = rows
        .iter()
        .map(|row| {
            row.cells
                .iter()
                .map(|cell| chars(&cell.to_string()))
                .chain([chars(&row.label)])
                .max()
                .unwrap_or(0)
                + 2
        })
        .collect();
    let mut header = format!("{:<label_width$}", "цель");
    for (row, width) in rows.iter().zip(&widths) {
        header.push_str(&format!("{:<width$}", row.label));
    }
    let mut lines = vec![header];
    for (target, name) in names.iter().enumerate() {
        let mut line = format!("{name:<label_width$}");
        for (row, width) in rows.iter().zip(&widths) {
            line.push_str(&format!("{:<width$}", row.cells[target].to_string()));
        }
        lines.push(line);
    }
    let label_column = rows.iter().map(|row| chars(&row.label)).max().unwrap_or(0);
    (lines, label_column)
}

/// Пробует каждую цель `attempts` раз подряд.
fn probe_all(targets: &[Target], attempts: usize, timeout: u64, curl: &Curl) -> Vec<Cell> {
    targets
        .iter()
        .map(|target| {
            let mut times = Vec::new();
            let mut ok = 0;
            for _ in 0..attempts {
                if let Some(ms) = probe(target, timeout, curl) {
                    ok += 1;
                    if let Some(ms) = ms {
                        times.push(ms);
                    }
                }
            }
            times.sort_unstable();
            let tls_ms = times.get(times.len() / 2).copied();
            Cell {
                ok,
                total: attempts,
                tls_ms,
            }
        })
        .collect()
}

/// Говорит один раз, что этот curl не печатает итог пробы.
fn note_broken_writeout(curl: &Curl, noted: &mut bool, output: &Output) {
    if !curl.writeout.get() && !*noted {
        *noted = true;
        output.line(
            "этот curl завершает HTTPS-запрос с -w кодом 43 (ошибка curl 8.8.0): время рукопожатия не измеряется",
        );
    }
}

/// Исход пробы с `-w`.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// curl оборвал запрос кодом 43: известная ошибка `-w`, а не ответ сети.
    BrokenWriteout,
    Unreachable,
    /// Сервер ответил; внутри — время рукопожатия, если curl его назвал.
    Reached(Option<u64>),
}

fn verdict(succeeded: bool, code: Option<i32>, stdout: &str) -> Verdict {
    // Код 43 — «функции библиотеки передан неверный аргумент»: исправный curl
    // так запрос не завершает.
    if code == Some(43) {
        return Verdict::BrokenWriteout;
    }
    match curl_result(succeeded, stdout) {
        Some(reached) => Verdict::Reached(reached),
        None => Verdict::Unreachable,
    }
}

/// Одна проба: `Some(мс рукопожатия)` при успехе (`None` внутри — время неизвестно).
fn probe(target: &Target, timeout: u64, curl: &Curl) -> Option<Option<u64>> {
    match &target.kind {
        TargetKind::Ping(host) => Command::new("ping.exe")
            .args(["-n", "1", "-w", "2000", host])
            .output()
            .ok()
            .filter(|output| output.status.success())
            .map(|_| None),
        TargetKind::Url(url) => {
            if !curl.writeout.get() {
                return plain(url, timeout, curl);
            }
            let output = Command::new(&curl.path)
                .args([
                    "-s".to_owned(),
                    "-o".to_owned(),
                    "NUL".to_owned(),
                    "-m".to_owned(),
                    timeout.to_string(),
                    "-w".to_owned(),
                    "%{http_code} %{time_appconnect}".to_owned(),
                    url.clone(),
                ])
                .output()
                .ok()?;
            match verdict(
                output.status.success(),
                output.status.code(),
                &String::from_utf8_lossy(&output.stdout),
            ) {
                Verdict::BrokenWriteout => {
                    curl.writeout.set(false);
                    plain(url, timeout, curl)
                }
                Verdict::Unreachable => None,
                Verdict::Reached(ms) => Some(ms),
            }
        }
    }
}

/// Проба без `-w`: цель доступна, если curl завершился успешно, — сервер ответил
/// любым кодом. Время рукопожатия остаётся неизвестным.
fn plain(url: &str, timeout: u64, curl: &Curl) -> Option<Option<u64>> {
    let status = Command::new(&curl.path)
        .args(["-s", "-o", "NUL", "-m", &timeout.to_string(), url])
        .output()
        .ok()?
        .status;
    status.success().then_some(None)
}

/// Разбирает ответ `curl -w "%{http_code} %{time_appconnect}"`: цель доступна,
/// если сервер ответил, — код ответа любой. Адрес без пути часто честно
/// отвечает 403 или 404 (`https://cdn.discordapp.com`), и это доступность;
/// заблокированное соединение не получает ответа вовсе (000).
fn curl_result(succeeded: bool, stdout: &str) -> Option<Option<u64>> {
    if !succeeded {
        return None;
    }
    let mut parts = stdout.split_whitespace();
    let code: u16 = parts.next()?.parse().ok()?;
    let seconds: f64 = parts.next()?.parse().ok()?;
    (code != 0).then_some(Some((seconds * 1000.0) as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(label: &str, cells: Vec<Cell>) -> Row {
        Row {
            label: label.to_owned(),
            cells,
            fakes: 0,
            splits: 0,
            held: 0,
            assembled: 0,
            autolist: 0,
        }
    }

    fn cell(ok: usize, total: usize, ms: Option<u64>) -> Cell {
        Cell {
            ok,
            total,
            tls_ms: ms,
        }
    }

    #[test]
    fn targets_are_read_from_the_zapret_list_format() {
        let text =
            "# comment\n\nDiscord = \"https://discord.com\"\nCloudflare = \"PING:1.1.1.1\"\n";
        let targets = read_targets(text).unwrap();
        assert_eq!(
            targets,
            vec![
                Target {
                    name: "Discord".to_owned(),
                    kind: TargetKind::Url("https://discord.com".to_owned())
                },
                Target {
                    name: "Cloudflare".to_owned(),
                    kind: TargetKind::Ping("1.1.1.1".to_owned())
                },
            ]
        );
        assert!(read_targets("broken line\n").is_err());
        assert!(read_targets("# only comments\n").is_err());
    }

    #[test]
    fn table_columns_line_up() {
        // Колонки — варианты, строки — цели; подпись длиннее ячеек раздвигает колонку.
        let names = vec!["YouTubeWeb".to_owned(), "ДлинноеИмяЦели".to_owned()];
        let rows = vec![
            row("без движка", vec![cell(0, 1, None), cell(0, 1, None)]),
            row("стратегия", vec![cell(1, 1, Some(155)), cell(1, 1, None)]),
        ];
        let (lines, label_column) = table(&names, &rows);
        assert_eq!(label_column, chars("без движка"));
        // Колонка целей — по самому длинному имени (14 знаков) и ещё два; каждая
        // колонка варианта — по самому длинному из подписи и ячеек, и ещё два.
        let expected = [
            format!("{:<16}{:<12}стратегия", "цель", "без движка"),
            format!("{:<16}{:<12}1/1 155 мс", "YouTubeWeb", "0/1"),
            format!("{:<16}{:<12}1/1", "ДлинноеИмяЦели", "0/1"),
        ];
        let actual: Vec<String> = lines
            .iter()
            .map(|line| line.trim_end().to_owned())
            .collect();
        assert_eq!(actual, expected);
        assert_eq!(cell(1, 3, Some(9)).to_string(), "1/3 9 мс");
        assert_eq!(cell(0, 3, Some(9)).to_string(), "0/3");
        assert_eq!(cell(3, 3, None).to_string(), "3/3");
    }

    #[test]
    fn any_server_answer_means_reachable() {
        // Адрес без пути честно отвечает 403 или 404 — цель доступна.
        assert_eq!(curl_result(true, "403 0.118430\n"), Some(Some(118)));
        assert_eq!(curl_result(true, "303 0.117814\r\n"), Some(Some(117)));
        // Заблокированному соединению никто не отвечает: кода ответа нет.
        assert_eq!(curl_result(true, "000 0.000000\n"), None);
        assert_eq!(curl_result(false, "000 0.000000\n"), None);
        assert_eq!(curl_result(true, "garbage"), None);
    }

    #[test]
    fn curl_without_writeout_is_recognised_by_its_error() {
        // Код 43 у curl с -w — ошибка самого curl (8.8.0), а не блокировка: проба
        // повторяется без -w. Остальные исходы читаются как раньше.
        assert_eq!(
            verdict(false, Some(43), "000 0.000000\n"),
            Verdict::BrokenWriteout
        );
        assert_eq!(
            verdict(false, Some(28), "000 0.000000\n"),
            Verdict::Unreachable
        );
        assert_eq!(
            verdict(false, Some(35), "000 0.000000\n"),
            Verdict::Unreachable
        );
        assert_eq!(
            verdict(true, Some(0), "200 0.150000\n"),
            Verdict::Reached(Some(150))
        );
        assert_eq!(verdict(false, None, ""), Verdict::Unreachable);
    }
}
