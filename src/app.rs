//! Запуск движка: отчёт о работе, остановка по сроку или по внешней команде.
//!
//! Одна и та же сессия обслуживает консоль (`rabz run`), службу и тестер: они
//! отличаются только тем, куда пишется отчёт и кто приказывает остановиться.
//!
//! Что попадает в отчёт, решает уровень журнала ([`Level`]): ошибки и итог —
//! всегда, запуск стратегии и события автолиста — с `info`, строка состояния
//! раз в 5 секунд — только с `debug`. Без файла журнала службы писали бы по
//! строке каждые 5 секунд.

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::engine::{Engine, EventSink, Outcome, WorkerReport};
use crate::lists::AutoList;
use crate::settings::Level;
use crate::stats::StatsSnapshot;
use crate::strategy::Strategy;

/// Куда пишется отчёт движка — в консоль или в журнал — и с каким уровнем.
#[derive(Clone)]
pub struct Output {
    writer: Arc<Mutex<dyn Write + Send>>,
    level: Level,
}

impl Output {
    /// Стандартный вывод с уровнем `info`.
    pub fn console() -> Self {
        Self::with_writer(Arc::new(Mutex::new(std::io::stdout())), Level::Info)
    }

    /// Файл журнала: дописывается, создаётся при необходимости. Уровень — `info`.
    pub fn file(path: &std::path::Path) -> Result<Self, std::io::Error> {
        if let Some(parent) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        Ok(Self::with_writer(Arc::new(Mutex::new(file)), Level::Info))
    }

    /// Тот же вывод, но с другим уровнем журнала.
    pub fn with_level(mut self, level: Level) -> Self {
        self.level = level;
        self
    }

    pub fn level(&self) -> Level {
        self.level
    }

    fn with_writer(writer: Arc<Mutex<dyn Write + Send>>, level: Level) -> Self {
        Self { writer, level }
    }

    /// Пишет строку на любом уровне; ошибки вывода (закрытая консоль) не мешают движку.
    pub fn line(&self, text: impl AsRef<str>) {
        let mut out = self
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = writeln!(out, "{}", text.as_ref());
        let _ = out.flush();
    }

    /// Пишет строку, если уровень не ниже `info`: запуск стратегии, события автолиста.
    pub fn info(&self, text: impl AsRef<str>) {
        if self.level >= Level::Info {
            self.line(text);
        }
    }

    /// Пишет строку только с уровнем `debug`: строка состояния.
    pub fn debug(&self, text: impl AsRef<str>) {
        if self.level >= Level::Debug {
            self.line(text);
        }
    }

    /// Приёмник сообщений от воркеров — той же подписи, что ждёт движок.
    ///
    /// Сообщения воркеров — события автолиста, уровень `info`.
    pub fn sink(self) -> EventSink {
        Arc::new(move |line: String| self.info(line))
    }
}

/// Вывод в память — для тестов.
#[cfg(test)]
pub struct Captured(Arc<Mutex<Vec<u8>>>);

#[cfg(test)]
impl Captured {
    pub fn new(level: Level) -> (Output, Self) {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        (Output::with_writer(buffer.clone(), level), Self(buffer))
    }

    pub fn lines(&self) -> Vec<String> {
        String::from_utf8_lossy(&self.0.lock().expect("буфер не отравлен"))
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

/// Загружает автолист стратегии, если стратегия его ведёт.
pub fn load_autolist(strategy: &Strategy) -> Result<Option<Arc<AutoList>>, String> {
    let Some(path) = &strategy.autolist_file else {
        return Ok(None);
    };
    let list = AutoList::load(path)
        .map_err(|error| format!("не удалось прочитать автолист {}: {error}", path.display()))?;
    Ok(Some(Arc::new(list)))
}

/// Запускает движок и следит за ним до остановки.
///
/// `duration` — сколько работать; `stop` — внешний приказ остановиться (Ctrl+C,
/// команда диспетчера служб). События детектора и отчёты уходят в `output`.
pub fn drive(
    strategy: Arc<Strategy>,
    cfg: Config,
    autolist: Option<Arc<AutoList>>,
    output: Output,
    duration: Option<Duration>,
    stop: Arc<dyn Fn() -> bool + Send + Sync>,
) -> Result<Outcome, String> {
    let plan = crate::shard::ShardPlan::for_config(&cfg);
    output.info(format!(
        "Стратегия «{}»: профилей {}, шардов {}, размер пачки {}, очередь хендла {} пакетов / {} МБ",
        strategy.name,
        strategy.profiles.len(),
        plan.count(),
        cfg.batch,
        cfg.queue.length,
        cfg.queue.size_bytes / 1_048_576
    ));
    for (index, profile) in strategy.profiles.iter().enumerate() {
        output.info(format!(
            "  {}. {}",
            index + 1,
            crate::strategy::describe(profile)
        ));
    }
    if let Some(list) = &autolist {
        output.info(format!("Автолист: {} записей", list.len()));
    }
    output.info(format!(
        "Детектор: {} неудач подряд, каждая в пределах {} с после предыдущей; {} повтора запроса — неудача",
        strategy.detector.fail_threshold,
        strategy.detector.fail_window_ms / 1000,
        strategy.detector.retrans_threshold
    ));

    let engine = Engine::start(cfg, strategy.clone(), autolist, output.clone().sink())
        .map_err(|error| error.to_string())?;
    if let Some(duration) = duration {
        output.info(format!(
            "Движок запущен на {} с, затем остановится сам.",
            duration.as_secs()
        ));
    } else {
        output.info("Движок запущен. Для остановки нажмите Ctrl+C.");
    }

    let mut previous: Vec<WorkerReport> = Vec::new();
    let mut last = Instant::now();
    let deadline = duration.map(|duration| Instant::now() + duration);
    while !stop() && !engine.is_failed() && deadline.is_none_or(|at| Instant::now() < at) {
        std::thread::sleep(Duration::from_millis(200));
        if last.elapsed() >= Duration::from_secs(5) {
            let now = engine.stats();
            output.debug(rates(&now, &previous, last.elapsed()));
            previous = now;
            last = Instant::now();
        }
    }
    let outcome = engine.wait();
    let names: Vec<String> = strategy
        .profiles
        .iter()
        .map(|profile| profile.name.clone())
        .collect();
    report(&outcome, &names, &output);
    if let Some(error) = &outcome.error {
        return Err(error.clone());
    }
    if outcome.panicked {
        return Err("воркер завершился паникой".to_owned());
    }
    Ok(outcome)
}

/// Итог работы: счётчики, сборка, детектор, профили, шарды.
pub fn report(outcome: &Outcome, profile_names: &[String], output: &Output) {
    let totals = outcome.totals();
    output.line("Движок остановлен.");
    output.line(format!(
        "Всего: исходящих {} пакетов, входящих {}, пачек {}, отправлено {}, фейков {}, разрезов {}",
        totals.recv, totals.inbound, totals.batches, totals.sent, totals.fakes, totals.splits
    ));
    output.line(format!(
        "Сборка из частей: задержано {}, собрано {}, отпущено без сборки {}",
        totals.held, totals.assembled, totals.expired
    ));
    output.line(format!(
        "Детектор: неудач {}, в автолист добавлено {}; потери {}, ошибки {}, фейки без таймштампа {}",
        totals.failures, totals.autolist, totals.dropped, totals.errors, totals.fakes_skipped
    ));
    if totals.profile_hits.iter().any(|&hits| hits > 0) {
        let parts: Vec<String> = totals
            .profile_hits
            .iter()
            .zip(profile_names)
            .filter(|(hits, _)| **hits > 0)
            .map(|(hits, name)| format!("«{name}» — {hits}"))
            .collect();
        output.line(format!(
            "Пакетов с воздействием по профилям: {}",
            parts.join(", ")
        ));
    }
    if outcome.workers.iter().any(|worker| worker.index > 0) {
        let total = totals.recv.max(1);
        let parts: Vec<String> = outcome
            .workers
            .iter()
            .map(|worker| {
                format!(
                    "{}: {:.1}%",
                    worker.index,
                    100.0 * worker.stats.recv as f64 / total as f64
                )
            })
            .collect();
        output.line(format!(
            "Распределение приёма по шардам: {}",
            parts.join(", ")
        ));
    }
    if let Some(error) = &outcome.error {
        output.line(format!("Ошибка: {error}"));
    }
}

/// Строка скоростей за интервал между двумя отчётами.
fn rates(now: &[WorkerReport], previous: &[WorkerReport], window: Duration) -> String {
    let sum = |workers: &[WorkerReport]| {
        workers
            .iter()
            .fold(StatsSnapshot::default(), |acc, worker| {
                acc.plus(worker.stats.clone())
            })
    };
    let (total, before) = (sum(now), sum(previous));
    let seconds = window.as_secs_f64().max(0.001);
    let per_sec = |field: fn(&StatsSnapshot) -> u64| {
        (field(&total).saturating_sub(field(&before)) as f64) / seconds
    };
    let mut line = format!(
        "{:>8.0} пакет/с  {:>8.0} отпр/с  {:>6.0} фейк/с  {:>5.0} разр/с  потери {}  ошибки {}  сборка: {}/{}  детектор: неудач {}, автолист +{}",
        per_sec(|stats| stats.recv + stats.inbound),
        per_sec(|stats| stats.sent),
        per_sec(|stats| stats.fakes),
        per_sec(|stats| stats.splits),
        total.dropped,
        total.errors,
        total.held,
        total.assembled,
        total.failures,
        total.autolist
    );
    // По шардам: видно, что ядро раскладывает пакеты по хендлам.
    if now.len() > 1 {
        let parts: Vec<String> = now
            .iter()
            .map(|worker| {
                let got = worker.stats.recv.saturating_sub(
                    previous
                        .iter()
                        .find(|old| old.index == worker.index)
                        .map_or(0, |old| old.stats.recv),
                );
                format!("{}:{}", worker.index, got)
            })
            .collect();
        line.push_str(&format!("   по шардам: {}", parts.join("  ")));
    }
    line
}
