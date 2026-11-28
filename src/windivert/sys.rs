//! Сырой ABI WinDivert 2.2 — по заголовку `windivert.h` из релиза 2.2.2.
//!
//! Модуль закрыт: наружу выходят только безопасные обёртки из [`super`].

// Имена типов и функций повторяют заголовок C один в один — так проще сверять.
#![allow(non_camel_case_types, dead_code, clippy::upper_case_acronyms)]

use core::ffi::{c_char, c_void};

use super::Address;

pub type HANDLE = *mut c_void;
pub type BOOL = i32;
pub type UINT = u32;
pub type INT16 = i16;
pub type INT64 = i64;
pub type UINT64 = u64;

/// Перечисления C в MSVC занимают `int`.
pub type WINDIVERT_LAYER = i32;
pub type WINDIVERT_PARAM = i32;
pub type WINDIVERT_SHUTDOWN = i32;

pub const INVALID_HANDLE_VALUE: HANDLE = -1_isize as HANDLE;

pub const LAYER_NETWORK: WINDIVERT_LAYER = 0;

pub const PRIORITY_HIGHEST: INT16 = 30000;
pub const PRIORITY_LOWEST: INT16 = -PRIORITY_HIGHEST;

pub const SHUTDOWN_RECV: WINDIVERT_SHUTDOWN = 0x1;

pub const PARAM_QUEUE_LENGTH: WINDIVERT_PARAM = 0;
pub const PARAM_QUEUE_TIME: WINDIVERT_PARAM = 1;
pub const PARAM_QUEUE_SIZE: WINDIVERT_PARAM = 2;
pub const PARAM_VERSION_MAJOR: WINDIVERT_PARAM = 3;
pub const PARAM_VERSION_MINOR: WINDIVERT_PARAM = 4;

pub const QUEUE_LENGTH_DEFAULT: UINT64 = 4096;
pub const QUEUE_LENGTH_MIN: UINT64 = 32;
pub const QUEUE_LENGTH_MAX: UINT64 = 16384;
pub const QUEUE_TIME_DEFAULT: UINT64 = 2000;
pub const QUEUE_TIME_MIN: UINT64 = 100;
pub const QUEUE_TIME_MAX: UINT64 = 16000;
pub const QUEUE_SIZE_DEFAULT: UINT64 = 4_194_304;
pub const QUEUE_SIZE_MIN: UINT64 = 65_535;
pub const QUEUE_SIZE_MAX: UINT64 = 33_554_432;

/// Максимум пакетов за один вызов `WinDivertRecvEx` / `WinDivertSendEx`.
pub const BATCH_MAX: usize = 0xFF;
/// Самый большой пакет, который драйвер вообще может отдать программе.
pub const MTU_MAX: usize = 40 + 0xFFFF;

pub type WinDivertOpen = unsafe extern "system" fn(
    filter: *const c_char,
    layer: WINDIVERT_LAYER,
    priority: INT16,
    flags: UINT64,
) -> HANDLE;

pub type WinDivertRecvEx = unsafe extern "system" fn(
    handle: HANDLE,
    packet: *mut c_void,
    packet_len: UINT,
    recv_len: *mut UINT,
    flags: UINT64,
    addr: *mut Address,
    addr_len: *mut UINT,
    overlapped: *mut c_void,
) -> BOOL;

pub type WinDivertSendEx = unsafe extern "system" fn(
    handle: HANDLE,
    packet: *const c_void,
    packet_len: UINT,
    send_len: *mut UINT,
    flags: UINT64,
    addr: *const Address,
    addr_len: UINT,
    overlapped: *mut c_void,
) -> BOOL;

pub type WinDivertShutdown =
    unsafe extern "system" fn(handle: HANDLE, how: WINDIVERT_SHUTDOWN) -> BOOL;

pub type WinDivertClose = unsafe extern "system" fn(handle: HANDLE) -> BOOL;

pub type WinDivertSetParam =
    unsafe extern "system" fn(handle: HANDLE, param: WINDIVERT_PARAM, value: UINT64) -> BOOL;

pub type WinDivertGetParam =
    unsafe extern "system" fn(handle: HANDLE, param: WINDIVERT_PARAM, value: *mut UINT64) -> BOOL;

pub type WinDivertHelperCompileFilter = unsafe extern "system" fn(
    filter: *const c_char,
    layer: WINDIVERT_LAYER,
    object: *mut c_char,
    object_len: UINT,
    error_str: *mut *const c_char,
    error_pos: *mut UINT,
) -> BOOL;
