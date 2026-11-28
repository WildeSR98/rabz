//! Служба Windows: работа движка без окна, запуск вместе с системой.
//!
//! Это третья (после [`crate::windivert`] и [`crate::console`]) обёртка с
//! `unsafe`: объявления нужных функций WinAPI и их структуры.
//!
//! В режиме службы главный поток отдаётся диспетчеру управления службами, а
//! цикл движка работает в отдельном потоке, пока диспетчер не пришлёт команду
//! остановки. Консоли у службы нет, поэтому отчёты движка пишутся в журнал.

use std::ffi::c_void;
use std::fmt;
use std::io;
use std::path::Path;
use std::ptr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

type Handle = *mut c_void;
type Bool = i32;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenSCManagerW(machine: *const u16, database: *const u16, desired: u32) -> Handle;
    #[allow(clippy::too_many_arguments)]
    fn CreateServiceW(
        manager: Handle,
        name: *const u16,
        display: *const u16,
        desired: u32,
        service_type: u32,
        start_type: u32,
        error_control: u32,
        binary: *const u16,
        group: *const u16,
        tag: *mut u32,
        dependencies: *const u16,
        account: *const u16,
        password: *const u16,
    ) -> Handle;
    fn OpenServiceW(manager: Handle, name: *const u16, desired: u32) -> Handle;
    fn DeleteService(service: Handle) -> Bool;
    fn CloseServiceHandle(handle: Handle) -> Bool;
    fn StartServiceW(service: Handle, count: u32, args: *const *const u16) -> Bool;
    fn ControlService(service: Handle, control: u32, status: *mut ServiceStatus) -> Bool;
    fn QueryServiceStatus(service: Handle, status: *mut ServiceStatus) -> Bool;
    fn StartServiceCtrlDispatcherW(table: *const ServiceTableEntry) -> Bool;
    fn RegisterServiceCtrlHandlerExW(
        name: *const u16,
        handler: Option<HandlerEx>,
        context: *mut c_void,
    ) -> Handle;
    fn SetServiceStatus(handle: Handle, status: *mut ServiceStatus) -> Bool;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    safe fn GetLastError() -> u32;
}

const SC_MANAGER_CONNECT: u32 = 0x0001;
const SC_MANAGER_CREATE_SERVICE: u32 = 0x0002;
const SERVICE_QUERY_STATUS: u32 = 0x0004;
const SERVICE_START: u32 = 0x0010;
const SERVICE_STOP: u32 = 0x0020;
const DELETE: u32 = 0x0001_0000;

const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
const SERVICE_AUTO_START: u32 = 0x0000_0002;
const SERVICE_ERROR_NORMAL: u32 = 0x0000_0001;

const SERVICE_CONTROL_STOP: u32 = 1;
const SERVICE_CONTROL_INTERROGATE: u32 = 4;
const SERVICE_CONTROL_SHUTDOWN: u32 = 5;
const SERVICE_ACCEPT_STOP: u32 = 1;
const SERVICE_ACCEPT_SHUTDOWN: u32 = 4;

const STATE_STOPPED: u32 = 1;
const STATE_START_PENDING: u32 = 2;
const STATE_STOP_PENDING: u32 = 3;
const STATE_RUNNING: u32 = 4;

const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_SERVICE_MARKED_FOR_DELETE: u32 = 1072;
const ERROR_SERVICE_EXISTS: u32 = 1073;
const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;
const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
const ERROR_INVALID_CONTROL_STATE: u32 = 1052;

/// Имя службы по умолчанию.
pub const DEFAULT_NAME: &str = "rabz";
/// Отображаемое имя службы.
const DISPLAY_NAME: &str = "rabz — движок обхода DPI";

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
    fn new(operation: &'static str) -> Self {
        Self {
            operation,
            code: GetLastError(),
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

#[repr(C)]
struct ServiceStatus {
    service_type: u32,
    state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    checkpoint: u32,
    wait_hint_ms: u32,
}

impl ServiceStatus {
    fn zeroed() -> Self {
        Self {
            service_type: 0,
            state: 0,
            controls_accepted: 0,
            win32_exit_code: 0,
            service_specific_exit_code: 0,
            checkpoint: 0,
            wait_hint_ms: 0,
        }
    }

    fn state(&self) -> Option<State> {
        Some(match self.state {
            STATE_STOPPED => State::Stopped,
            STATE_START_PENDING => State::StartPending,
            STATE_STOP_PENDING => State::StopPending,
            STATE_RUNNING => State::Running,
            _ => return None,
        })
    }
}

/// Строка UTF-16 с завершающим нулём.
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// Открытый диспетчер управления службами; закрывается при выходе из области.
struct Manager(Handle);

impl Manager {
    fn open(desired: u32) -> Result<Self, ServiceError> {
        // SAFETY: имена машины и базы пустые — локальная база.
        let handle = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), desired) };
        if handle.is_null() {
            return Err(ServiceError::new("не удалось открыть диспетчер служб"));
        }
        Ok(Self(handle))
    }

    /// Подключение для запроса состояния и управления: прав администратора не нужно.
    fn connect() -> Result<Self, ServiceError> {
        Self::open(SC_MANAGER_CONNECT)
    }
}

impl Drop for Manager {
    fn drop(&mut self) {
        // SAFETY: хендл получен в `open` и закрывается один раз.
        unsafe { CloseServiceHandle(self.0) };
    }
}

/// Открытая служба; закрывается при выходе из области.
struct Service(Handle);

impl Service {
    fn open(manager: &Manager, name: &str, operation: &'static str) -> Result<Self, ServiceError> {
        let name = wide(name);
        // SAFETY: хендл диспетчера жив; имя — строка с завершающим нулём.
        let handle = unsafe {
            OpenServiceW(
                manager.0,
                name.as_ptr(),
                SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP | DELETE,
            )
        };
        if handle.is_null() {
            return Err(ServiceError::new(operation));
        }
        Ok(Self(handle))
    }

    fn status(&self, operation: &'static str) -> Result<ServiceStatus, ServiceError> {
        let mut status = ServiceStatus::zeroed();
        // SAFETY: хендл службы жив; структура передаётся по указателю на живую память.
        if unsafe { QueryServiceStatus(self.0, &mut status) } == 0 {
            return Err(ServiceError::new(operation));
        }
        Ok(status)
    }

    /// Останавливает службу и ждёт остановки; уже остановленная — не ошибка.
    fn stop(&self) -> Result<(), ServiceError> {
        let mut status = self.status("опрос состояния службы")?;
        if status.state == STATE_STOPPED {
            return Ok(());
        }
        // SAFETY: хендл службы жив; структура приёма состояния жива до возврата.
        if unsafe { ControlService(self.0, SERVICE_CONTROL_STOP, &mut status) } == 0 {
            let error = ServiceError::new("остановка службы");
            return if error.code == ERROR_SERVICE_NOT_ACTIVE {
                Ok(())
            } else {
                Err(error)
            };
        }
        // Дожидаемся состояния «остановлена»: диспетчер закрывает службу не мгновенно.
        for _ in 0..150 {
            if self.status("опрос состояния службы")?.state == STATE_STOPPED {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        Err(ServiceError {
            operation: "служба не остановилась за 30 секунд",
            code: 0,
        })
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        // SAFETY: хендл получен в `open` и закрывается один раз.
        unsafe { CloseServiceHandle(self.0) };
    }
}

/// Служба с таким именем установлена.
pub fn is_installed(name: &str) -> Result<bool, ServiceError> {
    let manager = Manager::connect()?;
    match Service::open(&manager, name, "открытие службы") {
        Ok(_) => Ok(true),
        Err(error) if error.code == ERROR_SERVICE_DOES_NOT_EXIST => Ok(false),
        Err(error) => Err(error),
    }
}

/// Состояние установленной службы.
pub fn state(name: &str) -> Result<State, ServiceError> {
    let manager = Manager::connect()?;
    let service = Service::open(&manager, name, "открытие службы")?;
    service
        .status("опрос состояния службы")?
        .state()
        .ok_or(ServiceError {
            operation: "неизвестное состояние службы",
            code: 0,
        })
}

/// Регистрирует службу: запуск вместе с системой, без окна.
///
/// Служба запускает `exe` с аргументами `arguments`.
pub fn install(name: &str, exe: &Path, arguments: &str) -> Result<(), ServiceError> {
    let manager = Manager::open(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
    let (name, display) = (wide(name), wide(DISPLAY_NAME));
    let command = wide(&format!("\"{}\" {arguments}", exe.display()));
    // SAFETY: хендл диспетчера жив; строки с завершающим нулём; необязательные параметры пустые.
    let handle = unsafe {
        CreateServiceW(
            manager.0,
            name.as_ptr(),
            display.as_ptr(),
            SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP | DELETE,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            command.as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        )
    };
    if handle.is_null() {
        return Err(ServiceError::new("регистрация службы"));
    }
    // SAFETY: хендл только что создан и никому не передавался.
    unsafe { CloseServiceHandle(handle) };
    Ok(())
}

/// Удаляет службу; работающую перед этим останавливает.
pub fn remove(name: &str) -> Result<(), ServiceError> {
    let manager = Manager::connect()?;
    let service = Service::open(&manager, name, "открытие службы")?;
    service.stop()?;
    // SAFETY: хендл службы жив; пометка на удаление не требует других параметров.
    if unsafe { DeleteService(service.0) } == 0 {
        return Err(ServiceError::new("удаление службы"));
    }
    Ok(())
}

/// Запускает установленную службу.
pub fn start(name: &str) -> Result<(), ServiceError> {
    let manager = Manager::connect()?;
    let service = Service::open(&manager, name, "открытие службы")?;
    // SAFETY: хендл службы жив; аргументов нет.
    if unsafe { StartServiceW(service.0, 0, ptr::null()) } == 0 {
        let error = ServiceError::new("запуск службы");
        return if error.code == ERROR_SERVICE_ALREADY_RUNNING {
            Ok(())
        } else {
            Err(error)
        };
    }
    Ok(())
}

/// Останавливает работающую службу.
pub fn stop(name: &str) -> Result<(), ServiceError> {
    let manager = Manager::connect()?;
    let service = Service::open(&manager, name, "открытие службы")?;
    service.stop()
}

// --- Работа в роли службы ------------------------------------------------------

#[repr(C)]
struct ServiceTableEntry {
    name: *const u16,
    main: Option<ServiceMain>,
}

type ServiceMain = unsafe extern "system" fn(argc: u32, argv: *mut *mut u16);
type HandlerEx = unsafe extern "system" fn(
    control: u32,
    event: u32,
    data: *mut c_void,
    context: *mut c_void,
) -> u32;

/// Хендл статуса, полученный при регистрации обработчика.
static STATUS: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
/// Диспетчер приказал остановиться.
static STOP: AtomicBool = AtomicBool::new(false);
/// Текущее состояние — для ответа на запрос диспетчера.
static CURRENT: Mutex<State> = Mutex::new(State::Stopped);
/// Рабочая функция, которую выполняет служба.
static MAIN: Mutex<Option<ServiceBody>> = Mutex::new(None);

type ServiceBody = Box<dyn FnOnce() -> Result<(), String> + Send>;

/// Диспетчер приказал службе остановиться.
pub fn stop_requested() -> bool {
    STOP.load(Ordering::SeqCst)
}

/// Отдаёт поток диспетчеру служб и выполняет `main` в роли службы.
///
/// Возвращается, когда служба остановлена. Не в роли службы (запуск из
/// консоли) диспетчер отказывает — возвращается ошибка Win32.
pub fn run(main: impl FnOnce() -> Result<(), String> + Send + 'static) -> io::Result<()> {
    *MAIN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(main));
    let name = wide(DEFAULT_NAME);
    let table = [
        ServiceTableEntry {
            name: name.as_ptr(),
            main: Some(service_main),
        },
        ServiceTableEntry {
            name: ptr::null(),
            main: None,
        },
    ];
    // SAFETY: таблица с завершающей пустой записью жива до возврата; диспетчер
    // вызывает `service_main` сам и только один раз.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::from_raw_os_error(GetLastError() as i32));
    }
    Ok(())
}

/// Сообщает диспетчеру состояние службы.
fn report(state: State, exit_code: u32, wait_hint_ms: u32) {
    *CURRENT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = state;
    let handle = STATUS.load(Ordering::SeqCst);
    if handle.is_null() {
        return;
    }
    let mut status = ServiceStatus {
        service_type: SERVICE_WIN32_OWN_PROCESS,
        state: match state {
            State::Stopped => STATE_STOPPED,
            State::StartPending => STATE_START_PENDING,
            State::StopPending => STATE_STOP_PENDING,
            State::Running => STATE_RUNNING,
        },
        controls_accepted: if state == State::Running {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        win32_exit_code: 0,
        service_specific_exit_code: exit_code,
        checkpoint: 0,
        wait_hint_ms,
    };
    // SAFETY: хендл зарегистрирован ранее; структура жива до возврата из вызова.
    unsafe { SetServiceStatus(handle, &mut status) };
}

/// Обработчик команд диспетчера: вызывается системой в её потоке.
unsafe extern "system" fn on_control(
    control: u32,
    _event: u32,
    _data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            STOP.store(true, Ordering::SeqCst);
            report(State::StopPending, 0, 10_000);
        }
        SERVICE_CONTROL_INTERROGATE => {
            let current = *CURRENT
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            report(current, 0, 0);
        }
        _ => {}
    }
    0
}

/// Точка входа службы: диспетчер вызывает её в новом потоке.
unsafe extern "system" fn service_main(argc: u32, argv: *mut *mut u16) {
    // Служба может быть установлена под другим именем: диспетчер передаёт его первым аргументом.
    let name: Vec<u16> = if argc > 0 && !argv.is_null() {
        let mut text = Vec::new();
        let mut at = 0;
        // SAFETY: диспетчер передаёт массив из `argc` строк с завершающим нулём.
        while let Some(&unit) = unsafe { (*argv).add(at).as_ref() } {
            if unit == 0 {
                break;
            }
            text.push(unit);
            at += 1;
        }
        text.push(0);
        text
    } else {
        wide(DEFAULT_NAME)
    };
    // SAFETY: имя — строка с завершающим нулём; обработчик — статическая функция.
    let handle =
        unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(on_control), ptr::null_mut()) };
    STATUS.store(handle, Ordering::SeqCst);
    report(State::StartPending, 0, 10_000);

    let main = MAIN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    let worker = main.and_then(|main| {
        std::thread::Builder::new()
            .name("rabz-service".to_owned())
            .spawn(main)
            .ok()
    });
    let Some(worker) = worker else {
        report(State::Stopped, 1, 0);
        return;
    };
    // Даём запуску мгновение: ошибка стратегии или прав проявляется сразу, и
    // служба останавливается с кодом, не успев объявить себя работающей.
    for _ in 0..15 {
        if worker.is_finished() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    report(State::Running, 0, 0);
    // Пока идёт работа, изредка сообщаем диспетчеру, что остановка в процессе.
    let mut checkpoint = 0u32;
    while !worker.is_finished() {
        std::thread::sleep(std::time::Duration::from_millis(200));
        if stop_requested() {
            checkpoint += 1;
            *CURRENT
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = State::StopPending;
            // Контрольная точка растёт с каждой итерацией — так диспетчер видит прогресс.
            let handle = STATUS.load(Ordering::SeqCst);
            if !handle.is_null() {
                let mut status = ServiceStatus {
                    service_type: SERVICE_WIN32_OWN_PROCESS,
                    state: STATE_STOP_PENDING,
                    controls_accepted: 0,
                    win32_exit_code: 0,
                    service_specific_exit_code: 0,
                    checkpoint,
                    wait_hint_ms: 2000,
                };
                // SAFETY: хендл зарегистрирован; структура жива до возврата из вызова.
                unsafe { SetServiceStatus(handle, &mut status) };
            }
        }
    }
    let failed = !matches!(worker.join(), Ok(Ok(())));
    report(State::Stopped, u32::from(failed), 0);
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
}
