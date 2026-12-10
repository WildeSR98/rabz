//! Движок: открывает по хендлу WinDivert на шард, запускает по воркеру на
//! хендл и останавливает их.
//!
//! Горячий путь — в [`worker`]; здесь только запуск, параметры очередей и
//! остановка. Счётчики воркеров читаются в любой момент через [`Engine::stats`].

use std::ffi::CString;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::thread::JoinHandle;

use crate::config::Config;
use crate::lists::AutoList;
use crate::shard::ShardPlan;
use crate::stats::{Stats, StatsSnapshot};
use crate::strategy::Strategy;
use crate::windivert::{Error, Handle, Library, LoadError, Param};

/// Принимает строки журнала от воркеров.
pub type EventSink = Arc<dyn Fn(String) + Send + Sync>;

/// Запущенный движок. Пока значение живо, воркеры работают.
///
/// При выходе из области видимости движок останавливается: закрывает приём у
/// всех хендлов и дожидается воркеров.
pub struct Engine {
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
}

struct Shared {
    cfg: Config,
    strategy: StrategySlot,
    autolist: Option<Arc<AutoList>>,
    on_event: EventSink,
    workers: Vec<Arc<WorkerSlot>>,
    failed: AtomicBool,
    first_error: Mutex<Option<String>>,
}

/// Текущая стратегия движка. Воркер работает со своим снимком стратегии и
/// замечает смену по номеру поколения — горячий путь ничего не блокирует.
pub struct StrategySlot {
    strategy: RwLock<Arc<Strategy>>,
    /// Растёт с каждой сменой стратегии.
    generation: AtomicU64,
}

impl StrategySlot {
    pub(crate) fn new(strategy: Arc<Strategy>) -> Self {
        Self {
            strategy: RwLock::new(strategy),
            generation: AtomicU64::new(0),
        }
    }

    /// Снимок текущей стратегии.
    pub(crate) fn get(&self) -> Arc<Strategy> {
        let strategy = self.strategy.read().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&strategy)
    }

    /// Номер поколения: сменился — стратегию надо взять заново.
    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Ставит новую версию стратегии — ту же с перечитанными листами.
    fn replace(&self, strategy: Arc<Strategy>) {
        *self
            .strategy
            .write()
            .unwrap_or_else(PoisonError::into_inner) = strategy;
        self.generation.fetch_add(1, Ordering::Release);
    }
}

/// Хендл и счётчики одного воркера.
pub struct WorkerSlot {
    /// Номер шарда — с нуля.
    pub index: usize,
    /// Фильтр WinDivert, с которым открыт хендл.
    pub filter: String,
    handle: Handle,
    stats: Stats,
}

/// Ошибка запуска движка.
#[derive(Debug)]
pub enum StartError {
    /// Настройки некорректны.
    Config(String),
    /// `WinDivert.dll` не загрузилась.
    Library(LoadError),
    /// Фильтр шарда не компилируется.
    Filter(crate::windivert::FilterError),
    /// Вызов WinDivert завершился ошибкой.
    WinDivert(Error),
    /// Не удалось подготовить воркера.
    Setup(std::io::Error),
    /// Драйвер старше 2.2 — без пакетного приёма и отправки.
    OldDriver { major: u64, minor: u64 },
    /// Не удалось создать поток воркера.
    Thread(std::io::Error),
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(message) => write!(f, "неверные настройки: {message}"),
            Self::Library(error) => write!(f, "{error}"),
            Self::Filter(error) => write!(f, "{error}"),
            Self::WinDivert(error) => write!(f, "{error}"),
            Self::Setup(error) => write!(f, "не удалось подготовить воркера: {error}"),
            Self::OldDriver { major, minor } => write!(
                f,
                "загружен драйвер WinDivert {major}.{minor}: нужен 2.2 или новее"
            ),
            Self::Thread(error) => write!(f, "не удалось запустить воркер: {error}"),
        }
    }
}

impl std::error::Error for StartError {}

/// Отчёт воркера после остановки.
#[derive(Clone, Debug)]
pub struct WorkerReport {
    /// Номер шарда.
    pub index: usize,
    /// Фильтр WinDivert этого воркера.
    pub filter: String,
    /// Счётчики на момент остановки.
    pub stats: StatsSnapshot,
}

/// Итог работы движка.
#[derive(Clone, Debug)]
pub struct Outcome {
    /// Движок остановился из-за ошибки.
    pub failed: bool,
    /// Сообщение первой ошибки, если движение остановилось из-за неё.
    pub error: Option<String>,
    /// Какой-то воркер завершился паникой.
    pub panicked: bool,
    /// Отчёты воркеров.
    pub workers: Vec<WorkerReport>,
}

impl Outcome {
    /// Сумма счётчиков всех воркеров.
    pub fn totals(&self) -> StatsSnapshot {
        self.workers
            .iter()
            .fold(StatsSnapshot::default(), |sum, worker| {
                sum.plus(worker.stats.clone())
            })
    }
}

impl Engine {
    /// Открывает хендлы и запускает воркеров.
    ///
    /// Требует прав администратора: первый вызов ставит драйвер в систему.
    /// `autolist` — общий автолист; события детектора уходят в `on_event`.
    pub fn start(
        cfg: Config,
        strategy: Arc<Strategy>,
        autolist: Option<Arc<AutoList>>,
        on_event: EventSink,
    ) -> Result<Self, StartError> {
        cfg.validate().map_err(StartError::Config)?;
        for profile in &strategy.profiles {
            for action in &profile.actions {
                action.validate().map_err(StartError::Config)?;
            }
        }
        let lib = Library::load().map_err(StartError::Library)?;
        let plan = ShardPlan::for_config(&cfg);

        // Хендлы открываем по очереди: при ошибке уже открытые закроются сами.
        let mut workers = Vec::with_capacity(plan.count());
        for index in 0..plan.count() {
            let filter = plan.filter(index);
            lib.check_filter(&filter).map_err(StartError::Filter)?;
            let compiled = CString::new(filter.as_str()).expect("в фильтре нет нулевых байт");
            // Шардам хватает одного приоритета: их фильтры не пересекаются.
            let handle = lib
                .open(&compiled, cfg.priority)
                .map_err(StartError::WinDivert)?;
            tune(&handle, &cfg)?;
            workers.push(Arc::new(WorkerSlot {
                index,
                filter,
                handle,
                stats: Stats::new(strategy.profiles.len()),
            }));
        }

        // Хендлы держат собственные ссылки на библиотеку, пока живы.
        let shared = Arc::new(Shared {
            cfg,
            strategy: StrategySlot::new(strategy),
            autolist,
            on_event,
            workers,
            failed: AtomicBool::new(false),
            first_error: Mutex::new(None),
        });
        let mut engine = Self {
            shared,
            threads: Vec::new(),
        };
        for slot in &engine.shared.workers {
            let shared = Arc::clone(&engine.shared);
            let slot = Arc::clone(slot);
            let name = format!("rabz-{}", slot.index);
            let thread = std::thread::Builder::new()
                .name(name)
                .spawn(move || run_worker(shared, slot))
                .map_err(StartError::Thread)?;
            engine.threads.push(thread);
        }
        Ok(engine)
    }

    /// Счётчики воркеров на текущий момент.
    pub fn stats(&self) -> Vec<WorkerReport> {
        self.reports()
    }

    /// Какой-то воркер остановился из-за ошибки или паники.
    pub fn is_failed(&self) -> bool {
        self.shared.failed.load(Ordering::SeqCst)
    }

    /// Меняет стратегию на ходу — ту же с перечитанными листами.
    ///
    /// Воркеры берут новую версию перед обработкой следующей пачки. Номера
    /// профилей те же, поэтому поток, уже выбравший профиль, доживает с ним.
    pub fn replace_strategy(&self, strategy: Arc<Strategy>) {
        self.shared.strategy.replace(strategy);
    }

    /// Сообщение первой ошибки, если она была.
    pub fn error(&self) -> Option<String> {
        self.shared
            .first_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Просит воркеров остановиться: закрывает приём у всех хендлов.
    ///
    /// Уже перехваченные пакеты воркеры успеют вернуть в ядро. Повторный вызов безвреден.
    pub fn request_stop(&self) {
        self.shared.shutdown_handles();
    }

    /// Останавливает движок и дожидается воркеров.
    pub fn wait(mut self) -> Outcome {
        self.request_stop();
        let mut panicked = false;
        for thread in std::mem::take(&mut self.threads) {
            panicked |= thread.join().is_err();
        }
        Outcome {
            failed: self.shared.failed.load(Ordering::SeqCst),
            error: self.error(),
            panicked,
            workers: self.reports(),
        }
    }

    fn reports(&self) -> Vec<WorkerReport> {
        self.shared
            .workers
            .iter()
            .map(|worker| WorkerReport {
                index: worker.index,
                filter: worker.filter.clone(),
                stats: worker.stats.snapshot(),
            })
            .collect()
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.request_stop();
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// Настраивает очередь хендла и проверяет версию драйвера.
fn tune(handle: &Handle, cfg: &Config) -> Result<(), StartError> {
    let param = |param| handle.get_param(param).map_err(StartError::WinDivert);
    let (major, minor) = (param(Param::VersionMajor)?, param(Param::VersionMinor)?);
    // Пакетный приём и отправка появились в 2.2.
    if (major, minor) < (2, 2) {
        return Err(StartError::OldDriver { major, minor });
    }
    // Очередь — на максимум драйвера: при всплеске (50 вкладок сразу) пакеты ждут программы, а не теряются.
    handle
        .set_param(Param::QueueLength, u64::from(cfg.queue.length))
        .and_then(|()| handle.set_param(Param::QueueTime, u64::from(cfg.queue.time_ms)))
        .and_then(|()| handle.set_param(Param::QueueSize, u64::from(cfg.queue.size_bytes)))
        .map_err(StartError::WinDivert)
}

impl Shared {
    /// Останавливает приём у всех хендлов; будит воркеров, ждущих пакеты.
    fn shutdown_handles(&self) {
        for worker in &self.workers {
            let _ = worker.handle.shutdown_recv();
        }
    }

    /// Останавливает движок из-за ошибки в одном из воркеров.
    fn fail(&self, message: String) {
        self.failed.store(true, Ordering::SeqCst);
        self.first_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert_with(|| message.clone());
        // Прочие воркеры работают дальше — будим их: иначе пакеты в их очередях потеряются.
        self.shutdown_handles();
    }
}

fn run_worker(shared: Arc<Shared>, slot: Arc<WorkerSlot>) {
    // Если поток свернётся паникой, сторож остановит остальной движок.
    let guard = FailOnDrop {
        shared: Arc::clone(&shared),
        armed: true,
    };
    let worker = crate::worker::Worker::new(
        &slot.handle,
        &shared.strategy,
        shared.autolist.as_deref(),
        &shared.cfg,
        &slot.stats,
        &shared.on_event,
    );
    let result: Result<(), String> = match worker {
        Ok(mut worker) => worker.run().map_err(|error| error.to_string()),
        Err(error) => Err(format!("не удалось подготовить воркера: {error}")),
    };
    guard.disarm();
    if let Err(error) = result {
        shared.fail(format!("воркер {}: {error}", slot.index));
    }
}

/// Останавливает движок, если воркер завершился, не сняв сторож.
struct FailOnDrop {
    shared: Arc<Shared>,
    armed: bool,
}

impl FailOnDrop {
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for FailOnDrop {
    fn drop(&mut self) {
        if self.armed {
            self.shared.fail("воркер завершился аварийно".to_owned());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_reports_invalid_config_before_touching_the_driver() {
        let cfg = Config {
            batch: 0,
            ..Config::default()
        };
        let strategy = Strategy::from_options(
            "тест",
            None,
            None,
            vec![crate::config::PortRange::single(443)],
            false,
            Vec::new(),
            vec![crate::config::Action::new(crate::config::ActionKind::Fake)],
        );
        let engine = Engine::start(cfg, Arc::new(strategy), None, Arc::new(|_: String| {}));
        assert!(matches!(engine, Err(StartError::Config(_))));
    }

    #[test]
    fn slot_hands_over_a_new_strategy() {
        let strategy = |name: &str| {
            Strategy::from_options(name, None, None, Vec::new(), false, Vec::new(), Vec::new())
        };
        let slot = StrategySlot::new(Arc::new(strategy("первая")));
        assert_eq!(slot.generation(), 0);
        assert_eq!(slot.get().name, "первая");
        let fresh = Arc::new(strategy("та же, листы перечитаны"));
        slot.replace(Arc::clone(&fresh));
        assert_eq!(slot.generation(), 1);
        assert!(Arc::ptr_eq(&slot.get(), &fresh));
    }
}
