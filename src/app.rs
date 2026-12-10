//! Запуск движка: отчёт о работе, остановка по сроку или по внешней команде.
//!
//! Одна и та же сессия обслуживает консоль (`rabz run`), службу и тестер: они
//! отличаются только тем, куда пишется отчёт и кто приказывает остановиться.
//!
//! Что попадает в отчёт, решает уровень журнала ([`Level`]): ошибки и итог —
//! всегда, запуск стратегии и события автолиста — с `info`, строка состояния
//! раз в 5 секунд — только с `debug`. Без файла журнала службы писали бы по
//! строке каждые 5 секунд.
//!
//! Пока движок работает, раз в секунду проверяются файлы листов и автолиста:
//! изменившийся лист перечитывается без остановки ([`refresh_lists`]).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::engine::{Engine, EventSink, Outcome, WorkerReport};
use crate::lists::AutoList;
use crate::settings::Level;
use crate::stats::StatsSnapshot;
use crate::strategy::Strategy;
use crate::watch::Watch;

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

    // Листы и автолист перечитываются по изменению файла: проверка раз в секунду.
    let watched = watched_files(&strategy, autolist.as_deref());
    let mut watch = Watch::new(watched.clone());
    if !watched.is_empty() {
        let names: Vec<String> = watched.iter().map(|path| file_name(path)).collect();
        output.info(format!(
            "Файлы листов проверяются раз в секунду, изменение подхватывается без перезапуска: {}",
            names.join(", ")
        ));
    }

    let mut strategy = strategy;
    let engine = Engine::start(
        cfg,
        strategy.clone(),
        autolist.clone(),
        output.clone().sink(),
    )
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
    let mut watch_last = Instant::now();
    // Процессорное время: за окно строки состояния и за всю работу.
    let (cpu_start, wall_start) = (crate::cpu::sample(), Instant::now());
    let mut cpu_last = cpu_start;
    let deadline = duration.map(|duration| Instant::now() + duration);
    while !stop() && !engine.is_failed() && deadline.is_none_or(|at| Instant::now() < at) {
        std::thread::sleep(Duration::from_millis(200));
        if watch_last.elapsed() >= Duration::from_secs(1) {
            watch_last = Instant::now();
            let fresh = refresh_lists(&mut watch, &strategy, autolist.as_deref(), &output);
            if let Some(fresh) = fresh {
                engine.replace_strategy(Arc::clone(&fresh));
                strategy = fresh;
            }
        }
        if last.elapsed() >= Duration::from_secs(5) {
            let now = engine.stats();
            let window = last.elapsed();
            let (cpu_now, packets) = (crate::cpu::sample(), packets_since(&previous, &now));
            let mut line = rates(&now, &previous, window);
            if let Some(spend) = spend_between(cpu_last, cpu_now, window, packets) {
                line.push_str(&format!("  {spend}"));
            }
            output.debug(line);
            previous = now;
            cpu_last = cpu_now;
            last = Instant::now();
        }
    }
    let outcome = engine.wait();
    let names: Vec<String> = strategy
        .profiles
        .iter()
        .map(|profile| profile.name.clone())
        .collect();
    let totals = outcome.totals();
    let spend = spend_between(
        cpu_start,
        crate::cpu::sample(),
        wall_start.elapsed(),
        totals.recv + totals.inbound,
    );
    report(&outcome, &names, spend.as_ref(), &output);
    if let Some(error) = &outcome.error {
        return Err(error.clone());
    }
    if outcome.panicked {
        return Err("воркер завершился паникой".to_owned());
    }
    Ok(outcome)
}

/// Число пакетов между двумя отчётами: исходящие и входящие.
fn packets_since(previous: &[WorkerReport], now: &[WorkerReport]) -> u64 {
    let sum = |workers: &[WorkerReport]| -> u64 {
        workers
            .iter()
            .map(|worker| worker.stats.recv + worker.stats.inbound)
            .sum()
    };
    sum(now).saturating_sub(sum(previous))
}

/// Файлы, за которыми следит работающий движок: листы стратегии и автолист.
fn watched_files(strategy: &Strategy, autolist: Option<&AutoList>) -> Vec<PathBuf> {
    let mut files = strategy.list_files();
    if let Some(path) = autolist.and_then(AutoList::path) {
        if !files.iter().any(|file| file == path) {
            files.push(path.to_path_buf());
        }
    }
    files
}

/// Имя файла для журнала: листы лежат в одной папке, а пути у них длинные.
fn file_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |name| name.to_string_lossy().into_owned(),
    )
}

/// Перечитывает изменившиеся файлы — раз в секунду, пока движок работает.
///
/// Возвращает новую версию стратегии, если файлы листов менялись и прочитались:
/// её воркеры берут без остановки. Автолист перечитывается на месте. Лист,
/// который не читается, не ставится — работают прежние записи, ошибка в журнал.
fn refresh_lists(
    watch: &mut Watch,
    strategy: &Arc<Strategy>,
    autolist: Option<&AutoList>,
    output: &Output,
) -> Option<Arc<Strategy>> {
    let changed = watch.tick();
    if let Some(path) = autolist.and_then(AutoList::path) {
        if changed.iter().any(|file| file == path) {
            // Файл автолиста пишет и сам движок: после его же добавления ничего не меняется.
            let list = autolist.expect("файл автолиста изменился — автолист есть");
            match list.reload() {
                Ok(None) => {}
                Ok(Some((before, after))) => {
                    output.info(format!("Автолист перечитан: {before} -> {after} записей"))
                }
                Err(error) => {
                    output.line(format!("Автолист не перечитан, работает прежний: {error}"))
                }
            }
        }
    }
    if !changed
        .iter()
        .any(|path| strategy.list_files().contains(path))
    {
        return None;
    }
    match strategy.reload_lists() {
        Ok(fresh) => {
            let names: Vec<String> = changed.iter().map(|path| file_name(path)).collect();
            output.info(format!("Листы перечитаны: изменились {}", names.join(", ")));
            for line in strategy.list_changes(&fresh, &changed) {
                output.info(format!("  {line}"));
            }
            Some(Arc::new(fresh))
        }
        Err(error) => {
            output.line(format!("Листы не перечитаны, работают прежние: {error}"));
            None
        }
    }
}

/// Расход процессорного времени между показаниями; `None` — система времени не дала.
fn spend_between(
    earlier: Option<crate::cpu::Sample>,
    later: Option<crate::cpu::Sample>,
    wall: Duration,
    packets: u64,
) -> Option<crate::cpu::Spend> {
    Some(crate::cpu::Spend::between(earlier?, later?, wall, packets))
}

/// Итог работы: счётчики, сборка, детектор, профили, шарды, процессорное время.
pub fn report(
    outcome: &Outcome,
    profile_names: &[String],
    spend: Option<&crate::cpu::Spend>,
    output: &Output,
) {
    let totals = outcome.totals();
    output.line("Движок остановлен.");
    if let Some(spend) = spend {
        output.line(format!(
            "Процессорное время: {spend} ({} пакетов)",
            totals.recv + totals.inbound
        ));
    }
    output.line(format!(
        "Всего: исходящих {} пакетов, входящих {}, пачек {}, отправлено {}, фейков {}, разрезов {}, подставных сбросов {}",
        totals.recv,
        totals.inbound,
        totals.batches,
        totals.sent,
        totals.fakes,
        totals.splits,
        totals.resets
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Стратегия с хостлистом из файла и автолистом из `auto.txt`.
    fn setup(name: &str) -> (PathBuf, Arc<Strategy>, AutoList) {
        let dir = std::env::temp_dir().join(format!("rabz-app-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        std::fs::write(dir.join("hosts.txt"), "example.com\n").unwrap();
        std::fs::write(dir.join("auto.txt"), "first.net\n").unwrap();
        let text = r#"
name = "тест"

[[profile]]
name = "web"
proto = "tcp"
hostlist = ["hosts.txt"]

[[profile.desync]]
action = "fake"
blob = ["!"]

[detector]
autolist = "auto.txt"
"#;
        // Папка листов — как в настройках движка; без неё это `lists` от папки стратегии.
        let strategy = Arc::new(Strategy::parse(text, &dir, Some(&dir)).unwrap());
        let autolist = AutoList::load(&dir.join("auto.txt")).unwrap();
        (dir, strategy, autolist)
    }

    #[test]
    fn watched_files_are_lists_and_autolist() {
        let (dir, strategy, autolist) = setup("watched");
        assert_eq!(
            watched_files(&strategy, Some(&autolist)),
            [dir.join("hosts.txt"), dir.join("auto.txt")]
        );
        assert_eq!(watched_files(&strategy, None), [dir.join("hosts.txt")]);
    }

    #[test]
    fn changed_list_is_reread_and_reported() {
        let (dir, strategy, autolist) = setup("list");
        let (output, captured) = Captured::new(Level::Info);
        let mut watch = Watch::new(watched_files(&strategy, Some(&autolist)));
        let tick = |watch: &mut Watch| refresh_lists(watch, &strategy, Some(&autolist), &output);
        assert!(tick(&mut watch).is_none());
        assert!(captured.lines().is_empty());

        std::fs::write(dir.join("hosts.txt"), "example.com\nadded.org\n").unwrap();
        // Первая проверка только замечает изменение: файл может ещё дописываться.
        assert!(tick(&mut watch).is_none());
        assert!(captured.lines().is_empty());
        let fresh = tick(&mut watch).unwrap();
        assert!(
            fresh.profiles[0]
                .hostlist
                .as_ref()
                .unwrap()
                .contains(b"added.org")
        );
        assert!(
            !strategy.profiles[0]
                .hostlist
                .as_ref()
                .unwrap()
                .contains(b"added.org")
        );
        assert_eq!(
            captured.lines(),
            [
                "Листы перечитаны: изменились hosts.txt",
                "  профиль «web», хостлист: 1 -> 2 записей",
            ]
        );
        // Файл спокоен — перечитывания нет.
        assert!(tick(&mut watch).is_none());
        assert_eq!(captured.lines().len(), 2);
    }

    #[test]
    fn autolist_file_wins_over_memory() {
        let (dir, strategy, autolist) = setup("autolist");
        let (output, captured) = Captured::new(Level::Info);
        let mut watch = Watch::new(watched_files(&strategy, Some(&autolist)));
        let tick = |watch: &mut Watch| refresh_lists(watch, &strategy, Some(&autolist), &output);
        // Запись самого движка меняет файл, но не записи — журнал молчит.
        assert!(autolist.add(b"own.net").unwrap());
        assert!(tick(&mut watch).is_none());
        assert!(tick(&mut watch).is_none());
        assert!(autolist.contains(b"own.net"));
        assert!(captured.lines().is_empty());

        // Правка руками: одна запись ушла, другая пришла.
        std::fs::write(dir.join("auto.txt"), "hand.org\n").unwrap();
        assert!(tick(&mut watch).is_none());
        assert!(tick(&mut watch).is_none());
        assert!(autolist.contains(b"hand.org"));
        assert!(!autolist.contains(b"own.net"));
        assert_eq!(captured.lines(), ["Автолист перечитан: 2 -> 1 записей"]);
    }

    #[test]
    fn unreadable_list_keeps_old_entries() {
        let (dir, strategy, autolist) = setup("unreadable");
        let (output, captured) = Captured::new(Level::Info);
        let mut watch = Watch::new(watched_files(&strategy, Some(&autolist)));
        std::fs::remove_file(dir.join("hosts.txt")).unwrap();
        assert!(refresh_lists(&mut watch, &strategy, Some(&autolist), &output).is_none());
        assert!(refresh_lists(&mut watch, &strategy, Some(&autolist), &output).is_none());
        let lines = captured.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].starts_with(
                "Листы не перечитаны, работают прежние: профиль «web»: не удалось прочитать хостлист"
            ),
            "{}",
            lines[0]
        );
        assert!(
            strategy.profiles[0]
                .hostlist
                .as_ref()
                .unwrap()
                .contains(b"example.com")
        );
        // Ошибка не повторяется, пока файл не изменится снова.
        assert!(refresh_lists(&mut watch, &strategy, Some(&autolist), &output).is_none());
        assert_eq!(captured.lines().len(), 1);
    }
}
