//! Служба Windows: работа движка без окна, запуск вместе с системой.
//!
//! Установка, управление и роль службы — через крейт `windows-service`;
//! собственных объявлений WinAPI и `unsafe` для службы в движке больше нет
//! (остаются обёртки [`crate::windivert`] и [`crate::console`]).
//!
//! В режиме службы главный поток отдаётся диспетчеру управления службами, а
//! цикл движка работает в отдельном потоке, пока диспетчер не пришлёт команду
//! остановки. Консоли у службы нет, поэтому отчёты движка пишутся в журнал.

use std::ffi::OsString;
use std::fmt;
use std::io;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use windows_service::service::{
    Service, ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl,
    ServiceExitCode, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{Error as CrateError, define_windows_service, service_dispatcher};

/// Имя службы по умолчанию.
pub const DEFAULT_NAME: &str = "rabz";
/// Отображаемое имя службы.
const DISPLAY_NAME: &str = "rabz — движок обхода DPI";

const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INVALID_CONTROL_STATE: u32 = 1052;
const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;
const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
const ERROR_SERVICE_MARKED_FOR_DELETE: u32 = 1072;
const ERROR_SERVICE_EXISTS: u32 = 1073;

/// Состояние службы.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Stopped,
    StartPending,
    StopPending,
    Running,
}

/// Ошибка работы со службой: какая операция и код Win32.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceError {
    pub operation: &'static str,
    pub code: u32,
}

impl ServiceError {
    fn new(operation: &'static str, error: CrateError) -> Self {
        Self {
            operation,
            code: win32_code(&error),
        }
    }

    fn description(&self) -> Option<&'static str> {
        Some(match self.code {
            ERROR_ACCESS_DENIED => "нужны права администратора",
            ERROR_SERVICE_MARKED_FOR_DELETE => "служба уже помечена на удаление",
            ERROR_SERVICE_EXISTS => "служба с таким именем уже установлена",
            ERROR_SERVICE_ALREADY_RUNNING => "служба уже работает",
            ERROR_SERVICE_NOT_ACTIVE => "служба не запущена",
            ERROR_SERVICE_DOES_NOT_EXIST => "служба не установлена",
            ERROR_INVALID_CONTROL_STATE => "служба в другом состоянии (например, ещё запускается)",
            _ => return None,
        })
    }
}

impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: код Win32 {}", self.operation, self.code)?;
        if let Some(text) = self.description() {
            write!(f, " ({text})")?;
        }
        Ok(())
    }
}

impl std::error::Error for ServiceError {}

/// Код Win32 из ошибки крейта; всё прочее — недопустимый аргумент (имя или путь с нулём).
fn win32_code(error: &CrateError) -> u32 {
    match error {
        CrateError::Winapi(io) => io
            .raw_os_error()
            .map_or(ERROR_INVALID_PARAMETER, |code| code as u32),
        _ => ERROR_INVALID_PARAMETER,
    }
}

fn manager(access: ServiceManagerAccess) -> Result<ServiceManager, ServiceError> {
    ServiceManager::local_computer(None::<&str>, access)
        .map_err(|error| ServiceError::new("не удалось открыть диспетчер служб", error))
}

fn open(name: &str, access: ServiceAccess) -> Result<Service, ServiceError> {
    // Подключение к базе служб и запрос состояния прав администратора не требуют.
    manager(ServiceManagerAccess::CONNECT)?
        .open_service(name, access)
        .map_err(|error| ServiceError::new("открытие службы", error))
}

fn status(service: &Service) -> Result<ServiceStatus, ServiceError> {
    service
        .query_status()
        .map_err(|error| ServiceError::new("опрос состояния службы", error))
}

/// Дожидается состояния «остановлена»: диспетчер закрывает службу не мгновенно.
fn wait_stopped(service: &Service) -> Result<(), ServiceError> {
    for _ in 0..150 {
        if status(service)?.current_state == ServiceState::Stopped {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err(ServiceError {
        operation: "служба не остановилась за 30 секунд",
        code: 0,
    })
}

/// Останавливает службу, если она работает; уже остановленная — не ошибка.
fn stop_if_running(service: &Service) -> Result<(), ServiceError> {
    if status(service)?.current_state == ServiceState::Stopped {
        return Ok(());
    }
    match service.stop() {
        Ok(_) => wait_stopped(service),
        // Успела остановиться между опросом и командой.
        Err(error) if win32_code(&error) == ERROR_SERVICE_NOT_ACTIVE => Ok(()),
        Err(error) => Err(ServiceError::new("остановка службы", error)),
    }
}

/// Служба с таким именем установлена.
pub fn is_installed(name: &str) -> Result<bool, ServiceError> {
    match open(name, ServiceAccess::QUERY_STATUS) {
        Ok(_) => Ok(true),
        Err(error) if error.code == ERROR_SERVICE_DOES_NOT_EXIST => Ok(false),
        Err(error) => Err(error),
    }
}

/// Состояние установленной службы.
pub fn state(name: &str) -> Result<State, ServiceError> {
    let current = status(&open(name, ServiceAccess::QUERY_STATUS)?)?.current_state;
    match current {
        ServiceState::Stopped => Ok(State::Stopped),
        ServiceState::StartPending => Ok(State::StartPending),
        ServiceState::StopPending => Ok(State::StopPending),
        ServiceState::Running => Ok(State::Running),
        // Пауза и продолжение движку не посылаются; это состояние чужой службы с тем же именем.
        _ => Err(ServiceError {
            operation: "неизвестное состояние службы",
            code: current as u32,
        }),
    }
}

/// Регистрирует службу: запуск вместе с системой, без окна.
///
/// Служба запускает `exe` с аргументами `arguments`. Регистрация требует прав
/// администратора.
pub fn install(name: &str, exe: &Path, arguments: &[OsString]) -> Result<(), ServiceError> {
    manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?
        .create_service(
            &ServiceInfo {
                name: name.into(),
                display_name: DISPLAY_NAME.into(),
                service_type: ServiceType::OWN_PROCESS,
                start_type: ServiceStartType::AutoStart,
                error_control: ServiceErrorControl::Normal,
                executable_path: exe.to_path_buf(),
                launch_arguments: arguments.to_vec(),
                dependencies: vec![],
                account_name: None,
                account_password: None,
            },
            ServiceAccess::empty(),
        )
        .map(|_| ())
        .map_err(|error| ServiceError::new("регистрация службы", error))
}

/// Удаляет службу; работающую перед этим останавливает.
pub fn remove(name: &str) -> Result<(), ServiceError> {
    let service = open(
        name,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    )?;
    stop_if_running(&service)?;
    service
        .delete()
        .map_err(|error| ServiceError::new("удаление службы", error))
}

/// Запускает установленную службу; уже работающая — не ошибка.
pub fn start(name: &str) -> Result<(), ServiceError> {
    let service = open(name, ServiceAccess::QUERY_STATUS | ServiceAccess::START)?;
    match service.start(&[] as &[&str]) {
        Ok(()) => Ok(()),
        Err(error) if win32_code(&error) == ERROR_SERVICE_ALREADY_RUNNING => Ok(()),
        Err(error) => Err(ServiceError::new("запуск службы", error)),
    }
}

/// Останавливает работающую службу; уже остановленная — не ошибка.
pub fn stop(name: &str) -> Result<(), ServiceError> {
    stop_if_running(&open(
        name,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP,
    )?)
}

// --- Работа в роли службы ------------------------------------------------------

/// Рабочая функция, которую выполняет служба.
type ServiceBody = Box<dyn FnOnce() -> Result<(), String> + Send>;

/// Диспетчер приказал службе остановиться.
static STOP: AtomicBool = AtomicBool::new(false);
/// Рабочая функция, переданная в [`run`] и ждущая вызова диспетчера.
static MAIN: Mutex<Option<ServiceBody>> = Mutex::new(None);

/// Диспетчер приказал службе остановиться.
pub fn stop_requested() -> bool {
    STOP.load(Ordering::SeqCst)
}

// Точка входа службы для диспетчера: макрос разбирает его аргументы и зовёт `service_main`.
define_windows_service!(ffi_service_main, service_main);

/// Отдаёт поток диспетчеру служб и выполняет `main` в роли службы.
///
/// Возвращается, когда служба остановлена. Не в роли службы (запуск из
/// консоли) диспетчер отказывает — возвращается ошибка Win32.
pub fn run(main: impl FnOnce() -> Result<(), String> + Send + 'static) -> io::Result<()> {
    *MAIN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(main));
    service_dispatcher::start(DEFAULT_NAME, ffi_service_main).map_err(|error| match error {
        CrateError::Winapi(io) => io,
        other => io::Error::other(other.to_string()),
    })
}

/// Точка входа службы: диспетчер вызывает её в новом потоке.
fn service_main(arguments: Vec<OsString>) {
    // Служба может быть установлена под другим именем: диспетчер передаёт его первым аргументом.
    let name = arguments
        .first()
        .cloned()
        .unwrap_or_else(|| OsString::from(DEFAULT_NAME));
    let (events, wait) = mpsc::channel::<()>();
    let handler = move |control: ServiceControl| -> ServiceControlHandlerResult {
        match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                STOP.store(true, Ordering::SeqCst);
                let _ = events.send(());
                ServiceControlHandlerResult::NoError
            }
            // Запрос состояния: диспетчеру достаточно последнего сообщённого.
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };
    let Ok(status) = service_control_handler::register(&name, handler) else {
        return;
    };
    let report = |state: ServiceState, exit_code: u32, checkpoint: u32, wait_hint: Duration| {
        status
            .set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: state,
                controls_accepted: if state == ServiceState::Running {
                    ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
                } else {
                    ServiceControlAccept::empty()
                },
                exit_code: ServiceExitCode::Win32(exit_code),
                checkpoint,
                wait_hint,
                process_id: None,
            })
            .is_ok()
    };

    if !report(ServiceState::StartPending, 0, 0, Duration::from_secs(10)) {
        return;
    }
    let main = MAIN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    let Some(worker) = main.and_then(|main| {
        std::thread::Builder::new()
            .name("rabz-service".to_owned())
            .spawn(main)
            .ok()
    }) else {
        report(ServiceState::Stopped, 1, 0, Duration::ZERO);
        return;
    };
    // Даём запуску мгновение: ошибка стратегии или прав проявляется сразу, и
    // служба останавливается с кодом, не успев объявить себя работающей.
    for _ in 0..15 {
        if worker.is_finished() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if !report(ServiceState::Running, 0, 0, Duration::ZERO) {
        return;
    }

    // Ждём конец воркера; после команды остановки раз в 200 мс сообщаем диспетчеру,
    // что остановка в процессе, с растущей контрольной точкой — так он видит
    // прогресс и не считает службу зависшей.
    let mut checkpoint = 0u32;
    while !worker.is_finished() {
        if stop_requested() {
            checkpoint += 1;
            if !report(
                ServiceState::StopPending,
                0,
                checkpoint,
                Duration::from_secs(2),
            ) {
                break;
            }
        }
        let _ = wait.recv_timeout(Duration::from_millis(200));
    }
    let failed = !matches!(worker.join(), Ok(Ok(())));
    report(ServiceState::Stopped, u32::from(failed), 0, Duration::ZERO);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_service_is_reported_as_not_installed() {
        // Чтение базы служб не требует прав администратора и ничего не меняет.
        let name = format!("rabz-absent-{}", std::process::id());
        assert!(!is_installed(&name).unwrap());
        let error = state(&name).unwrap_err();
        assert_eq!(error.code, ERROR_SERVICE_DOES_NOT_EXIST);
        assert!(error.to_string().contains("не установлена"));
    }

    #[test]
    fn crate_errors_carry_win32_codes() {
        // Ошибка WinAPI даёт её код; прочие ошибки крейта — «недопустимый параметр».
        let winapi = CrateError::Winapi(io::Error::from_raw_os_error(5));
        assert_eq!(win32_code(&winapi), ERROR_ACCESS_DENIED);
        assert_eq!(
            win32_code(&CrateError::LaunchArgumentsNotSupported),
            ERROR_INVALID_PARAMETER
        );
        let error = ServiceError::new("тест", winapi);
        assert_eq!(
            error.to_string(),
            "тест: код Win32 5 (нужны права администратора)"
        );
    }
}
