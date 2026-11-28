//! Признак нажатия Ctrl+C.
//!
//! Даёт движку закончить работу спокойно: вернуть пакеты из очередей и
//! напечатать счётчики. Это вторая (после [`crate::windivert`]) обёртка с `unsafe`.

use std::sync::atomic::{AtomicBool, Ordering};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetConsoleCtrlHandler(
        handler: Option<unsafe extern "system" fn(event: u32) -> i32>,
        add: i32,
    ) -> i32;
}

/// `CTRL_C_EVENT`
const CTRL_C_EVENT: u32 = 0;

static STOP: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn on_ctrl_event(event: u32) -> i32 {
    // В обработчике можно лишь взводить флаг: остальная работа — в обычном потоке.
    if event != CTRL_C_EVENT {
        return 0;
    }
    STOP.store(true, Ordering::SeqCst);
    1
}

/// Установленный обработчик Ctrl+C. Пока значение живо, [`stop_requested`]
/// реагирует на нажатие.
#[derive(Debug)]
pub struct CtrlCGuard {
    installed: bool,
}

impl CtrlCGuard {
    /// Ставит обработчик. Если консоль его не приняла, [`stop_requested`]
    /// всегда возвращает `false`.
    pub fn install() -> Self {
        // SAFETY: обработчик — статическая функция, он лишь взводит атомарный флаг.
        let ok = unsafe { SetConsoleCtrlHandler(Some(on_ctrl_event), 1) };
        Self { installed: ok != 0 }
    }

    /// Обработчик установлен.
    pub fn is_installed(&self) -> bool {
        self.installed
    }
}

impl Drop for CtrlCGuard {
    fn drop(&mut self) {
        if self.installed {
            // SAFETY: снимается тот же обработчик, что ставился в `install`.
            unsafe { SetConsoleCtrlHandler(Some(on_ctrl_event), 0) };
        }
    }
}

/// Пользователь нажал Ctrl+C.
pub fn stop_requested() -> bool {
    STOP.load(Ordering::SeqCst)
}
