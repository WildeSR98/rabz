//! Тестер стратегий: перебирает стратегии по списку целей и выдаёт таблицу
//! «цель × стратегия»: строки — цели, колонки — варианты (без движка, стратегия
//! целиком, при `--profiles` каждый профиль отдельно). Каждая стратегия
//! запускается целиком, цели пробуются из этой же машины, затем стратегия
//! останавливается.
//!
//! По адресу делаются три пробы, как в тестере запрета (`utils\test zapret.ps1`):
//! HTTP/1.1, только TLS 1.2 и только TLS 1.3. Блокировка может пропускать один
//! способ и резать другой — цель открыта, когда открылись все три. `--attempts` —
//! повторы каждой пробы; проба открыта, если открылся хоть один повтор. Под
//! таблицей перечисляются цели, где открылись не все пробы, и считается, у каких
//! стратегий больше всего открытых целей: это подсчёт, выбор — за пользователем.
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
    /// Адрес: страница должна открыться всеми тремя пробами.
    Url(String),
    /// Хост должен отвечать на эхо-запрос.
    Ping(String),
}

impl Target {
    /// Пробы цели в порядке исполнения: по адресу — HTTP/1.1, TLS 1.2 и TLS 1.3,
    /// ping-цель — один эхо-запрос.
    fn probes(&self) -> &'static [Probe] {
        match self.kind {
            TargetKind::Url(_) => &ADDRESS_PROBES,
            TargetKind::Ping(_) => &[Probe::Ping],
        }
    }
}

/// Проба: один способ дойти до цели.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probe {
    /// Эхо-запрос (`ping.exe`).
    Ping,
    /// HTTP/1.1; версию TLS выбирают клиент и сервер.
    Http11,
    /// Только TLS 1.2.
    Tls12,
    /// Только TLS 1.3.
    Tls13,
}

/// Три пробы по адресу — как в тестере запрета.
const ADDRESS_PROBES: [Probe; 3] = [Probe::Http11, Probe::Tls12, Probe::Tls13];

impl Probe {
    fn name(self) -> &'static str {
        match self {
            Self::Ping => "ping",
            Self::Http11 => "HTTP/1.1",
            Self::Tls12 => "TLS 1.2",
            Self::Tls13 => "TLS 1.3",
        }
    }

    /// Аргументы `curl`, которые задают способ пробы; у ping-цели их нет.
    fn curl_args(self) -> &'static [&'static str] {
        match self {
            Self::Ping => &[],
            Self::Http11 => &["--http1.1"],
            Self::Tls12 => &["--tlsv1.2", "--tls-max", "1.2"],
            Self::Tls13 => &["--tlsv1.3", "--tls-max", "1.3"],
        }
    }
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
    /// Открылась ли каждая проба цели — хоть один из её повторов.
    pub opened: Vec<bool>,
    /// Медиана времени рукопожатия успешных проб, миллисекунды.
    pub tls_ms: Option<u64>,
}

impl Cell {
    /// Сколько проб открылись.
    fn opened_count(&self) -> usize {
        self.opened.iter().filter(|&&open| open).count()
    }

    /// Цель открыта: открылись все её пробы.
    fn is_open(&self) -> bool {
        self.opened.iter().all(|&open| open)
    }

    /// Названия проб, которые не открылись.
    fn closed(&self, probes: &[Probe]) -> Vec<&'static str> {
        probes
            .iter()
            .zip(&self.opened)
            .filter(|(_, open)| !**open)
            .map(|(probe, _)| probe.name())
            .collect()
    }
}

impl std::fmt::Display for Cell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (opened, total) = (self.opened_count(), self.opened.len());
        match (opened, self.tls_ms) {
            (0, _) => write!(f, "0/{total}"),
            (opened, Some(ms)) => write!(f, "{opened}/{total} {ms} мс"),
            (opened, None) => write!(f, "{opened}/{total}"),
        }
    }
}

/// Настройки тестера.
pub struct Settings {
    /// Стратегии; каждая проверяется отдельной колонкой таблицы. Загружает их
    /// вызывающий — из файлов или из параметров одного профиля.
    pub strategies: Vec<Strategy>,
    /// Настройки движка.
    pub cfg: Config,
    /// Повторов каждой пробы.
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

    for strategy in settings.strategies {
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
    output.line(format!(
        "клетка — открылось проб из {} ({}) и медиана рукопожатия успешных; у ping-цели — отвечает ли. Цель открыта, когда открылись все три.",
        ADDRESS_PROBES.len(),
        ADDRESS_PROBES.iter().map(|probe| probe.name()).collect::<Vec<_>>().join(", ")
    ));
    let partial = partial_lines(&targets, &rows);
    if !partial.is_empty() {
        output.line("");
        output.line("открылись не все пробы:");
        for line in partial {
            output.line(line);
        }
    }
    // «Без движка» — не стратегия: лучшие считаются по колонкам стратегий.
    let strategies = &rows[usize::from(settings.baseline)..];
    if let Some(line) = best_line(&targets, strategies) {
        output.line("");
        output.line(line);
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

/// Пробует каждую цель: по каждой её пробе — `attempts` повторов.
fn probe_all(targets: &[Target], attempts: usize, timeout: u64, curl: &Curl) -> Vec<Cell> {
    targets
        .iter()
        .map(|target| {
            let mut times = Vec::new();
            let mut opened = Vec::new();
            for probe in target.probes() {
                // Проба открыта, если открылся хоть один повтор.
                let mut reached = false;
                for _ in 0..attempts {
                    if let Some(ms) = probe_target(target, *probe, timeout, curl) {
                        reached = true;
                        if let Some(ms) = ms {
                            times.push(ms);
                        }
                    }
                }
                opened.push(reached);
            }
            times.sort_unstable();
            let tls_ms = times.get(times.len() / 2).copied();
            Cell { opened, tls_ms }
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

/// Одна проба цели: `Some(мс рукопожатия)` при успехе (`None` внутри — время
/// неизвестно), `None` — цель не открылась этой пробой.
fn probe_target(target: &Target, probe: Probe, timeout: u64, curl: &Curl) -> Option<Option<u64>> {
    match &target.kind {
        TargetKind::Ping(host) => Command::new("ping.exe")
            .args(["-n", "1", "-w", "2000", host])
            .output()
            .ok()
            .filter(|output| output.status.success())
            .map(|_| None),
        TargetKind::Url(url) => {
            let way = probe.curl_args();
            if !curl.writeout.get() {
                return plain(url, way, timeout, curl);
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
                ])
                .args(way)
                .arg(url.clone())
                .output()
                .ok()?;
            match verdict(
                output.status.success(),
                output.status.code(),
                &String::from_utf8_lossy(&output.stdout),
            ) {
                Verdict::BrokenWriteout => {
                    curl.writeout.set(false);
                    plain(url, way, timeout, curl)
                }
                Verdict::Unreachable => None,
                Verdict::Reached(ms) => Some(ms),
            }
        }
    }
}

/// Проба без `-w`: цель доступна, если curl завершился успешно, — сервер ответил
/// любым кодом. Время рукопожатия остаётся неизвестным.
fn plain(url: &str, way: &[&str], timeout: u64, curl: &Curl) -> Option<Option<u64>> {
    let status = Command::new(&curl.path)
        .args(["-s", "-o", "NUL", "-m", &timeout.to_string()])
        .args(way)
        .arg(url)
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

/// Строки о целях, где открылись не все пробы: колонка и перечень «цель — пробы».
fn partial_lines(targets: &[Target], rows: &[Row]) -> Vec<String> {
    rows.iter()
        .filter_map(|row| {
            let items: Vec<String> = row
                .cells
                .iter()
                .zip(targets)
                .filter(|(cell, _)| cell.opened_count() > 0 && !cell.is_open())
                .map(|(cell, target)| {
                    format!(
                        "{} — {}",
                        target.name,
                        cell.closed(target.probes()).join(", ")
                    )
                })
                .collect();
            (!items.is_empty()).then(|| format!("  {}: {}", row.label, items.join("; ")))
        })
        .collect()
}

/// Строка «Лучшие по числу открытых целей»: у скольких целей каждой стратегии
/// открылись все три пробы. Ping-цели не считаются; `None` — адресов в списке нет.
fn best_line(targets: &[Target], rows: &[Row]) -> Option<String> {
    let is_address = |target: &Target| matches!(target.kind, TargetKind::Url(_));
    let addresses = targets.iter().filter(|target| is_address(target)).count();
    if addresses == 0 || rows.is_empty() {
        return None;
    }
    let opens = |row: &Row| {
        row.cells
            .iter()
            .zip(targets)
            .filter(|(cell, target)| cell.is_open() && is_address(target))
            .count()
    };
    let best = rows.iter().map(opens).max()?;
    let who = if best == 0 {
        "ни у одной стратегии нет цели, открытой всеми тремя пробами".to_owned()
    } else {
        rows.iter()
            .filter(|row| opens(row) == best)
            .map(|row| row.label.clone())
            .collect::<Vec<_>>()
            .join(", ")
    };
    Some(format!(
        "Лучшие по числу открытых целей: {who} — {best} из {addresses}"
    ))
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

    fn cell(opened: &[bool], ms: Option<u64>) -> Cell {
        Cell {
            opened: opened.to_vec(),
            tls_ms: ms,
        }
    }

    fn target(name: &str, kind: TargetKind) -> Target {
        Target {
            name: name.to_owned(),
            kind,
        }
    }

    fn names(targets: &[Target]) -> Vec<String> {
        targets.iter().map(|target| target.name.clone()).collect()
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
        // По адресу — три пробы, у ping-цели одна.
        assert_eq!(targets[0].probes(), &ADDRESS_PROBES);
        assert_eq!(targets[1].probes(), &[Probe::Ping]);
    }

    #[test]
    fn probes_are_those_of_the_zapret_tester() {
        assert_eq!(Probe::Http11.curl_args(), ["--http1.1"]);
        assert_eq!(Probe::Tls12.curl_args(), ["--tlsv1.2", "--tls-max", "1.2"]);
        assert_eq!(Probe::Tls13.curl_args(), ["--tlsv1.3", "--tls-max", "1.3"]);
        assert_eq!(Probe::Ping.curl_args(), [""; 0]);
        let names: Vec<&str> = ADDRESS_PROBES.iter().map(|probe| probe.name()).collect();
        assert_eq!(names, ["HTTP/1.1", "TLS 1.2", "TLS 1.3"]);
    }

    #[test]
    fn table_columns_line_up() {
        // Колонки — варианты, строки — цели; подпись длиннее ячеек раздвигает колонку.
        let targets = vec![
            target(
                "YouTubeWeb",
                TargetKind::Url("https://www.youtube.com".to_owned()),
            ),
            target("ДлинноеИмяЦели", TargetKind::Ping("1.1.1.1".to_owned())),
        ];
        let rows = vec![
            row(
                "без движка",
                vec![cell(&[false; 3], None), cell(&[false], None)],
            ),
            row(
                "стратегия",
                vec![cell(&[true; 3], Some(155)), cell(&[true], None)],
            ),
        ];
        let (lines, label_column) = table(&names(&targets), &rows);
        assert_eq!(label_column, chars("без движка"));
        // Колонка целей — по самому длинному имени (14 знаков) и ещё два; каждая
        // колонка варианта — по самому длинному из подписи и ячеек, и ещё два.
        let expected = [
            format!("{:<16}{:<12}стратегия", "цель", "без движка"),
            format!("{:<16}{:<12}3/3 155 мс", "YouTubeWeb", "0/3"),
            format!("{:<16}{:<12}1/1", "ДлинноеИмяЦели", "0/1"),
        ];
        let actual: Vec<String> = lines
            .iter()
            .map(|line| line.trim_end().to_owned())
            .collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn cell_shows_how_many_probes_opened() {
        assert_eq!(cell(&[true; 3], Some(9)).to_string(), "3/3 9 мс");
        assert_eq!(cell(&[true, false, true], Some(9)).to_string(), "2/3 9 мс");
        assert_eq!(cell(&[false, false, true], None).to_string(), "1/3");
        assert_eq!(cell(&[false; 3], Some(9)).to_string(), "0/3");
        assert_eq!(cell(&[true], None).to_string(), "1/1");
        assert!(cell(&[true, true, true], None).is_open());
        assert!(!cell(&[true, false, true], None).is_open());
    }

    #[test]
    fn partial_targets_name_the_probes_that_did_not_open() {
        let targets = vec![
            target(
                "DiscordMain",
                TargetKind::Url("https://discord.com".to_owned()),
            ),
            target(
                "YouTubeWeb",
                TargetKind::Url("https://www.youtube.com".to_owned()),
            ),
            target("Cloudflare", TargetKind::Ping("1.1.1.1".to_owned())),
        ];
        let rows = vec![
            row(
                "без движка",
                vec![
                    cell(&[true; 3], None),
                    cell(&[true, false, false], None),
                    cell(&[true], None),
                ],
            ),
            row(
                "general",
                vec![
                    cell(&[true, false, true], None),
                    cell(&[false; 3], None),
                    cell(&[true], None),
                ],
            ),
        ];
        // Не открывались вовсе — не перечисляются: это видно в клетке.
        assert_eq!(
            partial_lines(&targets, &rows),
            [
                "  без движка: YouTubeWeb — TLS 1.2, TLS 1.3",
                "  general: DiscordMain — TLS 1.2",
            ]
        );
        let complete = vec![row(
            "general",
            vec![
                cell(&[true; 3], None),
                cell(&[true; 3], None),
                cell(&[true], None),
            ],
        )];
        assert!(partial_lines(&targets, &complete).is_empty());
    }

    #[test]
    fn best_line_counts_targets_opened_by_all_three_probes() {
        let targets = vec![
            target(
                "DiscordMain",
                TargetKind::Url("https://discord.com".to_owned()),
            ),
            target(
                "YouTubeWeb",
                TargetKind::Url("https://www.youtube.com".to_owned()),
            ),
            target(
                "GoogleMain",
                TargetKind::Url("https://www.google.com".to_owned()),
            ),
            // Ping-цель в подсчёте не участвует.
            target("Cloudflare", TargetKind::Ping("1.1.1.1".to_owned())),
        ];
        let cells = |second: bool| {
            vec![
                cell(&[true; 3], None),
                cell(&[second, second, second], None),
                cell(&[true; 3], None),
                cell(&[true], None),
            ]
        };
        let rows = vec![
            row("general", cells(false)),
            row("general-alt", cells(true)),
            row("general-exp", cells(true)),
        ];
        // Открытая всеми тремя пробами цель считается; две из трёх проб — нет.
        assert_eq!(
            best_line(&targets, &rows).unwrap(),
            "Лучшие по числу открытых целей: general-alt, general-exp — 3 из 3"
        );
        let partial = vec![row(
            "general",
            vec![
                cell(&[true, false, true], None),
                cell(&[true; 3], None),
                cell(&[false; 3], None),
                cell(&[true], None),
            ],
        )];
        assert_eq!(
            best_line(&targets, &partial).unwrap(),
            "Лучшие по числу открытых целей: general — 1 из 3"
        );
        // Ни у кого нет полностью открытой цели.
        let none = vec![row(
            "general",
            vec![
                cell(&[true, false, true], None),
                cell(&[false; 3], None),
                cell(&[false; 3], None),
                cell(&[true], None),
            ],
        )];
        assert_eq!(
            best_line(&targets, &none).unwrap(),
            "Лучшие по числу открытых целей: ни у одной стратегии нет цели, открытой всеми тремя пробами — 0 из 3"
        );
        // Одни ping-цели — считать нечего.
        let pings = vec![target("Cloudflare", TargetKind::Ping("1.1.1.1".to_owned()))];
        assert_eq!(best_line(&pings, &rows), None);
        assert_eq!(best_line(&targets, &[]), None);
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
