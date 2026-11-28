//! Листы движка: хостлист с именами хоста и ипсет с адресами и подсетями.
//!
//! Оба листа неизменяемы после загрузки и читаются из всех потоков без
//! блокировок: движок хранит их в одном `Arc<Lists>`.

pub mod autolist;
pub mod hostlist;
pub mod ipset;

use std::sync::Arc;

pub use autolist::AutoList;
pub use hostlist::HostList;
pub use ipset::IpSet;

/// Все листы движка.
#[derive(Debug, Default)]
pub struct Lists {
    pub hostlist: HostList,
    pub ipset: IpSet,
}

impl Lists {
    /// Собирает листы движка из готовых хостлиста и ипсета.
    pub fn new(hostlist: HostList, ipset: IpSet) -> Self {
        Self { hostlist, ipset }
    }

    /// То же, сразу для передачи воркерам.
    pub fn shared(hostlist: HostList, ipset: IpSet) -> Arc<Self> {
        Arc::new(Self::new(hostlist, ipset))
    }
}
