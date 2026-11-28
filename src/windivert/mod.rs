//! Привязки к WinDivert 2.2 — безопасные обёртки над `WinDivert.dll`.
//!
//! Это один из двух модулей пакета с `unsafe` (второй — [`crate::console`]).
//! Библиотека загружается во время выполнения через `LoadLibraryW`, поэтому
//! пакет собирается и проходит тесты без `WinDivert.dll`: она нужна только при
//! запуске движка.
//!
//! ABI сверен с заголовком `windivert.h` релиза 2.2.2; всё `"WinDivert 3.0+"`
//! сюда не входит.

mod sys;

use std::ffi::{CStr, CString, c_char, c_void};
use std::fmt;
use std::ptr::{self, NonNull};
use std::sync::Arc;

use crate::desync::Checksums;
use sys::{BOOL, UINT, UINT64};

/// Максимум пакетов за один вызов приёма или отправки (`WINDIVERT_BATCH_MAX`).
pub const BATCH_MAX: usize = sys::BATCH_MAX;
/// Самый большой пакет, который может выдать драйвер (`WINDIVERT_MTU_MAX`);
/// меньше этого буфер приёма делать нельзя.
pub const MTU_MAX: usize = sys::MTU_MAX;

#[link(name = "kernel32")]
unsafe extern "system" {
    safe fn GetLastError() -> u32;

    fn LoadLibraryW(file_name: *const u16) -> *mut c_void;

    fn GetProcAddress(module: *mut c_void, name: *const c_char) -> *mut c_void;

    fn FreeLibrary(module: *mut c_void) -> BOOL;
}

/// `ERROR_INSUFFICIENT_BUFFER`
pub const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
/// `ERROR_NO_DATA`: приём закрыт через [`Handle::shutdown_recv`] и очередь пуста.
pub const ERROR_NO_DATA: u32 = 232;
/// `ERROR_OPERATION_ABORTED`
pub const ERROR_OPERATION_ABORTED: u32 = 995;
/// `ERROR_HOST_UNREACHABLE`: у пакета-импостора TTL дошёл до нуля.
pub const ERROR_HOST_UNREACHABLE: u32 = 1232;

/// Ошибка вызова WinDivert: какая операция и какой код Win32.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    pub operation: &'static str,
    pub code: u32,
}

impl Error {
    fn last(operation: &'static str) -> Self {
        Self {
            operation,
            code: GetLastError(),
        }
    }

    /// Приём закрыт и очередь пуста — воркер заканчивает работу.
    pub fn is_shutdown(&self) -> bool {
        matches!(self.code, ERROR_NO_DATA | ERROR_OPERATION_ABORTED)
    }

    /// Ядро отбросило пакет с исчерпанным TTL; остальная пачка отправлена.
    pub fn is_ttl_expired(&self) -> bool {
        self.code == ERROR_HOST_UNREACHABLE
    }

    /// Пояснения по таблице ошибок из документации WinDivert.
    fn description(&self) -> Option<&'static str> {
        Some(match self.code {
            2 => "не найден файл драйвера WinDivert64.sys — положите его рядом с rabz.exe",
            5 => "нужны права администратора",
            87 => "неверный фильтр, слой, приоритет или флаги",
            122 => "буфер приёма меньше пакета",
            232 => "приём закрыт, очередь пуста",
            577 => "у драйвера нет действительной подписи",
            654 => "загружена несовместимая версия драйвера WinDivert",
            1060 => "драйвер не установлен",
            1232 => "у пакета-импостора TTL дошёл до нуля",
            1275 => "драйвер заблокирован антивирусом либо среда не поддерживает драйверы",
            1753 => "отключена служба базовой платформы фильтрации (BFE)",
            _ => return None,
        })
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: код Win32 {}", self.operation, self.code)?;
        if let Some(text) = self.description() {
            write!(f, " ({text})")?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {}

/// Адрес пакета WinDivert (`WINDIVERT_ADDRESS`): направление, признаки пакета
/// и флаги контрольных сумм.
///
/// Адрес возвращается в ядро вместе с пакетом: он задаёт направление и говорит,
/// каким контрольным суммам в пакете можно верить.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Address {
    timestamp: i64,
    /// Битовое поле: младшие 8 бит — слой, следующие 8 — событие, затем однобитные признаки.
    flags: u32,
    reserved2: u32,
    /// Данные слоя; для сетевого слоя — индекс интерфейса и подынтерфейса.
    data: [u64; 8],
}

const _: () = assert!(size_of::<Address>() == 80);

const OUTBOUND: u32 = 1 << 17;
const LOOPBACK: u32 = 1 << 18;
const IMPOSTOR: u32 = 1 << 19;
const IPV6: u32 = 1 << 20;
const IP_CHECKSUM: u32 = 1 << 21;
const TCP_CHECKSUM: u32 = 1 << 22;
const UDP_CHECKSUM: u32 = 1 << 23;

impl Address {
    /// Пакет покидает машину (иначе — входит в неё).
    pub fn is_outbound(&self) -> bool {
        self.flags & OUTBOUND != 0
    }

    /// Петлевой пакет: отправитель и получатель — эта машина.
    pub fn is_loopback(&self) -> bool {
        self.flags & LOOPBACK != 0
    }

    /// Пакет внедрён другой программой, а не пришёл из стека или из сети.
    pub fn is_impostor(&self) -> bool {
        self.flags & IMPOSTOR != 0
    }

    /// Пакет несёт IPv6 (иначе IPv4).
    pub fn is_ipv6(&self) -> bool {
        self.flags & IPV6 != 0
    }

    /// Отмечает пересчитанные контрольные суммы как верные.
    ///
    /// Суммы, которые не пересчитывались, сохраняют флаги исходного пакета:
    /// ядро само досчитает те, что помечены как неверные.
    pub fn mark_checksums(&mut self, recalculated: &Checksums) {
        if recalculated.ip == Some(true) {
            self.flags |= IP_CHECKSUM;
        }
        if recalculated.tcp == Some(true) {
            self.flags |= TCP_CHECKSUM;
        }
        if recalculated.udp == Some(true) {
            self.flags |= UDP_CHECKSUM;
        }
    }
}

/// Пачка, полученная из [`Handle::recv_ex`]: пакеты лежат в буфере вплотную
/// друг к другу, по одному адресу на пакет.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Received<'a> {
    buf: &'a [u8],
    addr: &'a [Address],
}

impl<'a> Received<'a> {
    /// Байты всех пакетов пачки; длину каждого даёт [`crate::packet::ip_total_len`].
    pub fn bytes(&self) -> &'a [u8] {
        self.buf
    }

    /// Адреса пакетов; их число — размер пачки.
    pub fn addr(&self) -> &'a [Address] {
        self.addr
    }
}

/// Параметр хендла для [`Handle::set_param`] и [`Handle::get_param`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Param {
    QueueLength,
    QueueTime,
    QueueSize,
    VersionMajor,
    VersionMinor,
}

impl Param {
    fn code(self) -> sys::WINDIVERT_PARAM {
        match self {
            Self::QueueLength => sys::PARAM_QUEUE_LENGTH,
            Self::QueueTime => sys::PARAM_QUEUE_TIME,
            Self::QueueSize => sys::PARAM_QUEUE_SIZE,
            Self::VersionMajor => sys::PARAM_VERSION_MAJOR,
            Self::VersionMinor => sys::PARAM_VERSION_MINOR,
        }
    }
}

/// Находит адрес экспортируемой функции и приводит его к типу из [`sys`].
macro_rules! bind {
    ($module:expr, $name:ident) => {{
        let symbol = concat!(stringify!($name), "\0");
        // SAFETY: модуль загружен; имя — статическая строка с завершающим нулём.
        let addr = unsafe { GetProcAddress($module, symbol.as_ptr().cast::<c_char>()) };
        match NonNull::new(addr) {
            // SAFETY: WinDivert.dll экспортирует `$name` с сигнатурой, записанной в `sys::$name`;
            // адрес функции и указатель на неё одинаковы по размеру.
            Some(ptr) => Ok(unsafe { std::mem::transmute::<*mut c_void, sys::$name>(ptr.as_ptr()) }),
            None => Err(stringify!($name)),
        }
    }};
}

struct FnTable {
    open: sys::WinDivertOpen,
    recv_ex: sys::WinDivertRecvEx,
    send_ex: sys::WinDivertSendEx,
    shutdown: sys::WinDivertShutdown,
    close: sys::WinDivertClose,
    set_param: sys::WinDivertSetParam,
    get_param: sys::WinDivertGetParam,
    compile_filter: sys::WinDivertHelperCompileFilter,
}

impl FnTable {
    fn load(module: *mut c_void) -> Result<Self, &'static str> {
        Ok(Self {
            open: bind!(module, WinDivertOpen)?,
            recv_ex: bind!(module, WinDivertRecvEx)?,
            send_ex: bind!(module, WinDivertSendEx)?,
            shutdown: bind!(module, WinDivertShutdown)?,
            close: bind!(module, WinDivertClose)?,
            set_param: bind!(module, WinDivertSetParam)?,
            get_param: bind!(module, WinDivertGetParam)?,
            compile_filter: bind!(module, WinDivertHelperCompileFilter)?,
        })
    }
}

/// Загруженная `WinDivert.dll` с таблицей её функций.
///
/// Общего состояния библиотека не держит, поэтому её можно использовать из
/// любого потока.
pub struct Library {
    module: NonNull<c_void>,
    fns: FnTable,
}

// SAFETY: `Library` после загрузки не меняется, а WinDivert.dll допускает вызовы из любого потока.
unsafe impl Send for Library {}
unsafe impl Sync for Library {}

/// Ошибка при загрузке `WinDivert.dll`.
#[derive(Debug)]
pub enum LoadError {
    /// Библиотека не загрузилась; `code` — код Win32.
    NotFound { file_name: String, code: u32 },
    /// В библиотеке нет нужной функции: это WinDivert старее 2.2.
    MissingFunction {
        file_name: String,
        function: &'static str,
    },
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound { file_name, code } => write!(
                f,
                "не удалось загрузить {file_name} (код Win32 {code}); \
                 положите WinDivert.dll и WinDivert64.sys рядом с rabz.exe"
            ),
            Self::MissingFunction {
                file_name,
                function,
            } => write!(
                f,
                "в {file_name} нет функции {function}: нужна WinDivert версии 2.2 или новее"
            ),
        }
    }
}

impl std::error::Error for LoadError {}

/// Ошибка в тексте фильтра.
#[derive(Debug)]
pub struct FilterError {
    pub filter: String,
    /// Позиция ошибки в символах фильтра.
    pub position: u32,
    pub message: String,
}

impl fmt::Display for FilterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ошибка в фильтре (позиция {}): {}\n  {}",
            self.position, self.message, self.filter
        )
    }
}

impl std::error::Error for FilterError {}

impl Library {
    /// Загружает `WinDivert.dll` обычным порядком поиска: сначала папка `rabz.exe`.
    pub fn load() -> Result<Arc<Self>, LoadError> {
        Self::load_path("WinDivert.dll")
    }

    /// Загружает библиотеку по заданному имени или пути.
    pub fn load_path(file_name: &str) -> Result<Arc<Self>, LoadError> {
        let wide: Vec<u16> = file_name.encode_utf16().chain([0]).collect();
        // SAFETY: строка завершена нулём и жива до возврата из вызова.
        let module = unsafe { LoadLibraryW(wide.as_ptr()) };
        let Some(module) = NonNull::new(module) else {
            return Err(LoadError::NotFound {
                file_name: file_name.to_owned(),
                code: GetLastError(),
            });
        };
        match FnTable::load(module.as_ptr()) {
            Ok(fns) => Ok(Arc::new(Self { module, fns })),
            Err(function) => {
                // SAFETY: модуль только что загружен и ещё никому не виден.
                unsafe { FreeLibrary(module.as_ptr()) };
                Err(LoadError::MissingFunction {
                    file_name: file_name.to_owned(),
                    function,
                })
            }
        }
    }

    /// Проверяет текст фильтра, не открывая хендла.
    pub fn check_filter(&self, filter: &str) -> Result<(), FilterError> {
        let compiled = CString::new(filter).map_err(|_| FilterError {
            filter: filter.to_owned(),
            position: 0,
            message: "в фильтре есть нулевой байт".to_owned(),
        })?;
        let mut error_str: *const c_char = ptr::null();
        let mut error_pos: UINT = 0;
        // SAFETY: строка фильтра жива до возврата из вызова; буфер объекта не передаётся,
        // поэтому компилируется только проверка.
        let ok = unsafe {
            (self.fns.compile_filter)(
                compiled.as_ptr(),
                sys::LAYER_NETWORK,
                ptr::null_mut(),
                0,
                &mut error_str,
                &mut error_pos,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        // SAFETY: WinDivert возвращает указатель на статическую строку с завершающим нулём.
        let message = unsafe { CStr::from_ptr(error_str) }
            .to_string_lossy()
            .into_owned();
        Err(FilterError {
            filter: filter.to_owned(),
            position: error_pos,
            message,
        })
    }

    /// Открывает хендл сетевого слоя с данным фильтром.
    ///
    /// Первый вызов ставит драйвер в систему, для этого нужны права администратора.
    pub fn open(self: &Arc<Self>, filter: &CStr, priority: i16) -> Result<Handle, Error> {
        // SAFETY: строка фильтра жива до возврата из вызова; флаги 0 — без особых режимов.
        let raw = unsafe { (self.fns.open)(filter.as_ptr(), sys::LAYER_NETWORK, priority, 0) };
        match NonNull::new(raw) {
            Some(raw) if raw.as_ptr() != sys::INVALID_HANDLE_VALUE => Ok(Handle {
                lib: Arc::clone(self),
                raw,
            }),
            _ => Err(Error::last("WinDivertOpen")),
        }
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: модуль загружен в `load_path` и выгружается ровно один раз —
        // вместе с последней ссылкой; все хендлы держат свою ссылку на библиотеку.
        unsafe { FreeLibrary(self.module.as_ptr()) };
    }
}

/// Открытый хендл WinDivert: свой фильтр и своя очередь в ядре.
///
/// При закрытии хендла его очередь освобождается, а подходящие под фильтр
/// пакеты больше не перехватываются.
pub struct Handle {
    lib: Arc<Library>,
    raw: NonNull<c_void>,
}

// SAFETY: хендл — объект ядра; драйвер синхронизирует обращения сам.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Handle {
    /// Задаёт параметр очереди хендла.
    pub fn set_param(&self, param: Param, value: u64) -> Result<(), Error> {
        // SAFETY: хендл открыт и живёт в `self.raw` до закрытия.
        let ok = unsafe { (self.lib.fns.set_param)(self.raw.as_ptr(), param.code(), value) };
        if ok != 0 {
            Ok(())
        } else {
            Err(Error::last("WinDivertSetParam"))
        }
    }

    /// Читает параметр хендла.
    pub fn get_param(&self, param: Param) -> Result<u64, Error> {
        let mut value: UINT64 = 0;
        // SAFETY: хендл открыт; `value` жива до возврата из вызова.
        let ok = unsafe { (self.lib.fns.get_param)(self.raw.as_ptr(), param.code(), &mut value) };
        if ok != 0 {
            Ok(value)
        } else {
            Err(Error::last("WinDivertGetParam"))
        }
    }

    /// Прекращает постановку новых пакетов в очередь хендла.
    ///
    /// Уже стоящие пакеты продолжают выдаваться, а по опустошении очереди
    /// [`Self::recv_ex`] возвращает ошибку с признаком [`Error::is_shutdown`].
    pub fn shutdown_recv(&self) -> Result<(), Error> {
        // SAFETY: хендл открыт и живёт в `self.raw` до закрытия.
        let ok = unsafe { (self.lib.fns.shutdown)(self.raw.as_ptr(), sys::SHUTDOWN_RECV) };
        if ok != 0 {
            Ok(())
        } else {
            Err(Error::last("WinDivertShutdown"))
        }
    }

    /// Принимает пачку пакетов одним системным вызовом.
    ///
    /// `buf` принимает байты пакетов, `addr` — их адреса; длина `addr` задаёт
    /// максимальный размер пачки. Блокируется, пока не появится хотя бы один пакет.
    /// `buf` должен быть не меньше [`sys::MTU_MAX`], иначе пакет, не влезший
    /// в буфер, теряется.
    pub fn recv_ex<'a>(
        &self,
        buf: &'a mut [u8],
        addr: &'a mut [Address],
    ) -> Result<Received<'a>, Error> {
        debug_assert!(!addr.is_empty() && addr.len() <= BATCH_MAX);
        debug_assert!(buf.len() >= sys::MTU_MAX);
        let mut addr_len = std::mem::size_of_val(addr) as UINT;
        let mut recv_len: UINT = 0;
        // SAFETY: буферы живы до возврата из вызова и не пересекаются; `addr_len`
        // на входе — ёмкость массива адресов в байтах, на выходе — число записанных байт.
        let ok = unsafe {
            (self.lib.fns.recv_ex)(
                self.raw.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len() as UINT,
                &mut recv_len,
                0,
                addr.as_mut_ptr(),
                &mut addr_len,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(Error::last("WinDivertRecvEx"));
        }
        let count = (addr_len as usize / size_of::<Address>()).min(addr.len());
        let received = (recv_len as usize).min(buf.len());
        debug_assert!(addr_len as usize % size_of::<Address>() == 0);
        Ok(Received {
            buf: &buf[..received],
            addr: &addr[..count],
        })
    }

    /// Отправляет пачку пакетов одним системным вызовом, сохраняя их порядок.
    ///
    /// Пакеты лежат в `packets` вплотную, а их границы ядро берёт из поля длины
    /// IP-заголовка — после изменения пакета это поле должно быть точным.
    /// Адресов должно быть ровно по одному на пакет.
    pub fn send_ex(&self, packets: &[u8], addr: &[Address]) -> Result<(), Error> {
        debug_assert!(!packets.is_empty() && !addr.is_empty() && addr.len() <= BATCH_MAX);
        let mut send_len: UINT = 0;
        // SAFETY: буферы живы до возврата из вызова; `addr_len` — размер массива
        // адресов в байтах, то есть по одному адресу на пакет.
        let ok = unsafe {
            (self.lib.fns.send_ex)(
                self.raw.as_ptr(),
                packets.as_ptr().cast::<c_void>(),
                packets.len() as UINT,
                &mut send_len,
                0,
                addr.as_ptr(),
                std::mem::size_of_val(addr) as UINT,
                ptr::null_mut(),
            )
        };
        if ok != 0 {
            Ok(())
        } else {
            Err(Error::last("WinDivertSendEx"))
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: хендл открыт в `Library::open` и закрывается ровно один раз.
        unsafe { (self.lib.fns.close)(self.raw.as_ptr()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_matches_c_layout() {
        assert_eq!(size_of::<Address>(), 80);
        assert_eq!(align_of::<Address>(), 8);
    }

    #[test]
    fn checksum_flags_are_marked_selectively() {
        let mut addr = Address::default();
        addr.mark_checksums(&Checksums {
            ip: Some(true),
            tcp: None,
            udp: Some(false),
        });
        assert_eq!(addr.flags & IP_CHECKSUM, IP_CHECKSUM);
        assert_eq!(addr.flags & TCP_CHECKSUM, 0);
        assert_eq!(addr.flags & UDP_CHECKSUM, 0);
    }

    #[test]
    fn flag_accessors_read_their_own_bits() {
        let mut addr = Address::default();
        assert!(!addr.is_impostor() && !addr.is_loopback());
        addr.flags = IMPOSTOR | IPV6;
        assert!(addr.is_impostor() && addr.is_ipv6());
        assert!(!addr.is_loopback());
    }

    #[test]
    fn constants_match_config() {
        // Настройки проверяются по своим константам — они обязаны совпадать с заголовком.
        let queue = crate::config::QueueConfig::default();
        assert_eq!(BATCH_MAX, crate::config::BATCH_MAX);
        assert_eq!(
            sys::QUEUE_LENGTH_MIN,
            u64::from(crate::config::QueueConfig::LENGTH_MIN)
        );
        assert_eq!(
            sys::QUEUE_LENGTH_MAX,
            u64::from(crate::config::QueueConfig::LENGTH_MAX)
        );
        assert_eq!(
            sys::QUEUE_TIME_MIN,
            u64::from(crate::config::QueueConfig::TIME_MIN)
        );
        assert_eq!(
            sys::QUEUE_TIME_MAX,
            u64::from(crate::config::QueueConfig::TIME_MAX)
        );
        assert_eq!(
            sys::QUEUE_SIZE_MIN,
            u64::from(crate::config::QueueConfig::SIZE_MIN)
        );
        assert_eq!(
            sys::QUEUE_SIZE_MAX,
            u64::from(crate::config::QueueConfig::SIZE_MAX)
        );
        assert_eq!(sys::QUEUE_LENGTH_DEFAULT, 4096);
        assert_eq!(u64::from(queue.length), sys::QUEUE_LENGTH_MAX);
        assert_eq!(u64::from(queue.size_bytes), sys::QUEUE_SIZE_MAX);
    }

    #[test]
    fn shutdown_is_recognised_by_code() {
        assert!(Error::last_for_test(ERROR_NO_DATA).is_shutdown());
        assert!(Error::last_for_test(ERROR_OPERATION_ABORTED).is_shutdown());
        assert!(!Error::last_for_test(87).is_shutdown());
    }

    #[test]
    fn known_codes_have_explanation() {
        assert!(Error::last_for_test(1275).description().is_some());
        assert!(Error::last_for_test(5).description().is_some());
        assert!(Error::last_for_test(0x7FFF_FFFF).description().is_none());
    }

    impl Error {
        fn last_for_test(code: u32) -> Self {
            Self {
                operation: "тест",
                code,
            }
        }
    }
}
