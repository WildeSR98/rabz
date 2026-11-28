//! Тестер стратегий: перебирает стратегии по списку целей и выдаёт таблицу
//! «стратегия × цель». Каждая стратегия запускается целиком, цели пробуются
//! из этой же машины, затем стратегия останавливается.
//!
//! Пробы делает системный `curl.exe` (HTTPS) и `ping.exe`; своих сетевых
//! зависимостей у движка нет.

use std::path::{Path, PathBuf};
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
    /// Файлы стратегий; каждая проверяется отдельной строкой таблицы.
    pub strategies: Vec<PathBuf>,
    /// Настройки движка.
    pub cfg: Config,
    /// Проб на цель.
    pub attempts: usize,
    /// Секунд на пробу.
    pub timeout: u64,
    /// Путь к `curl.exe`.
    pub curl: PathBuf,
    /// Добавить строку «без движка».
    pub baseline: bool,
    /// Добавить строку на каждый профиль стратегий.
    pub profiles: bool,
}

/// Строка таблицы.
struct Row {
    label: String,
    cells: Vec<Cell>,
    /// Сколько фейков и разрезов отправил движок за строку.
    fakes: u64,
    splits: u64,
    held: u64,
    assembled: u64,
    autolist: u64,
}

/// Проводит проверки и печатает таблицу.
pub fn run(settings: Settings, targets: Vec<Target>, output: &Output) -> Result<(), String> {
    let names: Vec<String> = targets.iter().map(|target| target.name.clone()).collect();
    let width = names.iter().map(String::len).chain([18]).max().unwrap_or(18).max(18);
    let column = names.iter().map(String::len).max().unwrap_or(8).max(10) + 2;
    let mut rows: Vec<Row> = Vec::new();

    if settings.baseline {
        output.line("проверка без движка ...");
        let cells = probe_all(&targets, settings.attempts, settings.timeout, &settings.curl);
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
        let strategy = Strategy::load(path)?;
        let strategy = Arc::new(strategy);
        output.line(format!("проверка стратегии «{}» ...", strategy.name));
        let mut variants: Vec<(String, Strategy)> = vec![(strategy.name.clone(), (*strategy).clone())];
        if settings.profiles {
            for profile in &strategy.profiles {
                let mut single = (*strategy).clone();
                single.profiles = vec![profile.clone()];
                variants.push((format!("  профиль {}", profile.name), single));
            }
        }
        for (label, variant) in variants {
            let autolist = app::load_autolist(&variant)?;
            let cfg = Config {
                capture: variant.capture(),
                ..settings.cfg.clone()
            };
            let engine = Engine::start(cfg, Arc::new(variant.clone()), autolist, output.clone().sink())
                .map_err(|error| error.to_string())?;
            // Драйвер ставится при первом вызове: даём ему время до первой пробы.
            std::thread::sleep(Duration::from_millis(700));
            let cells = probe_all(&targets, settings.attempts, settings.timeout, &settings.curl);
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

    let mut header = format!("{:<width$}", "стратегия");
    for name in &names {
        header.push_str(&format!("{name:<column$}"));
    }
    output.line("");
    output.line(header);
    for row in &rows {
        let mut line = format!("{:<width$}", row.label);
        for cell in &row.cells {
            line.push_str(&format!("{cell:<column$}"));
        }
        output.line(line);
    }
    output.line("");
    output.line("за строку (фейки / разрезы / задержано / собрано / автолист):");
    for row in &rows {
        output.line(format!(
            "  {:<width$} {} / {} / {} / {} / {}",
            row.label, row.fakes, row.splits, row.held, row.assembled, row.autolist
        ));
    }
    Ok(())
}

/// Пробует каждую цель `attempts` раз подряд.
fn probe_all(targets: &[Target], attempts: usize, timeout: u64, curl: &Path) -> Vec<Cell> {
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

/// Одна проба: `Some(мс рукопожатия)` при успехе (`None` внутри — время неизвестно).
pub fn probe(target: &Target, timeout: u64, curl: &Path) -> Option<Option<u64>> {
    match &target.kind {
        TargetKind::Ping(host) => Command::new("ping.exe")
            .args(["-n", "1", "-w", "2000", host])
            .output()
            .ok()
            .filter(|output| output.status.success())
            .map(|_| None),
        TargetKind::Url(url) => {
            let output = Command::new(curl)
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
            let text = String::from_utf8_lossy(&output.stdout);
            let mut parts = text.split_whitespace();
            let code: u16 = parts.next()?.parse().ok()?;
            let seconds: f64 = parts.next()?.parse().ok()?;
            (output.status.success() && (200..400).contains(&code)).then_some(Some((seconds * 1000.0) as u64))
        }
    }
}
