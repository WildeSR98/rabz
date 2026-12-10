//! Стратегия: набор профилей и общие настройки, прочитанные из файла.
//!
//! Файл стратегии — TOML на языке zapret2. Для потока берётся первый подошедший
//! профиль, поэтому порядок профилей в файле — это порядок проверки. Воздействия
//! профиля — цепочка `[[profile.desync]]`: на одном пакете они исполняются по
//! порядку и так же ложатся в провод. Заготовки фейков и шаблоны считаются от
//! папки самого файла, если в `[files]` не задан другой `base`. Листы и автолист —
//! от папки листов, которую задают настройки движка; без неё — это `lists` от
//! `base` стратегии. Файлы листов работающий движок перечитывает сам, когда они
//! меняются ([`Strategy::reload_lists`]).
//!
//! ```toml
//! name = "пример"
//!
//! [[profile]]
//! name = "youtube"
//! proto = "tcp"                  # tcp или udp
//! ports = [443]                  # числа или диапазоны "1024-65535"; без ключа — любой порт
//! hostlist = ["list-google.txt"]
//! hostlist-exclude = ["list-exclude.txt"]
//! ipset = ["ipset-all.txt"]
//! ipset-exclude = ["ipset-exclude.txt"]
//! l7 = ["discord", "stun"]       # только для udp: quic discord stun unknown
//! autolist = true                # профиль ведёт автолист
//!
//! [[profile.desync]]             # воздействия — цепочка; исполняются по порядку
//! action = "fake"                # fake, multisplit, multidisorder, fakedsplit, hostfakesplit,
//! blob = ["bin/tls_clienthello_www_google_com.bin"]   # syndata, send, udplen, quic-upgrade, wssize, …
//! repeats = 8                    # «!» — встроенный фейк, «0x…» — байты прямо в значении
//! tls-mod = ["rnd", "dupsid", "sni=www.google.com"]
//! tcp-ts = -600000               # дурение: tcp-ts, tcp-seq, tcp-ack, tcp-ts-up, tcp-md5
//! ip-id = "zero"                 # seq, zero, rnd, none
//! payload = "tls_client_hello"   # вид нагрузки: список видов, all или known
//! out-range = "-n4"              # предел: a, x или -nN, -dN, -sN — у каждого воздействия свой
//!
//! [[profile.desync]]
//! action = "multisplit"
//! split-pos = [1, "midsld-1"]    # число — после N байт; маркеры: method, host, endhost, sld,
//! seqovl = 681                   #   midsld, endsld, sniext — со смещением, например sniext+1
//! seqovl-pattern = "bin/tls_clienthello_www_google_com.bin"
//!
//! [detector]
//! fail-threshold = 3             # неудач подряд до записи в автолист
//! fail-window = 60               # секунд между соседними неудачами серии
//! retrans-threshold = 3          # повторов запроса до неудачи
//! autolist = "list-auto.txt"
//!
//! [update]                       # откуда `rabz update` берёт листы: имя файла в
//! "ipset-all.txt" = ".service/ipset-service.txt"   # папке листов — адрес у репозитория
//! "list-general.txt" = "lists/list-general.txt"
//! ```

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::config::{
    Action, ActionKind, Capture, IpIdMode, MAX_ACTIONS, MAX_FAKE_LEN, Marker, PayloadFilter,
    PortRange, Range, SplitPos, overlap_from,
};
use crate::lists::{HostList, IpSet};
use crate::toml::{Entry, Table, Value};

/// Транспорт, на котором работает профиль.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

/// Протокол прикладного уровня, по которому профиль отбирает датаграммы UDP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L7Filter {
    Http,
    Tls,
    Quic,
    Discord,
    Stun,
    Unknown,
}

impl L7Filter {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "http" => Some(Self::Http),
            "tls" => Some(Self::Tls),
            "quic" => Some(Self::Quic),
            "discord" => Some(Self::Discord),
            "stun" => Some(Self::Stun),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Версия IP потока, к которой применяется профиль (`filter-l3` в zapret).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L3 {
    Ipv4,
    Ipv6,
}

impl L3 {
    /// `ipv4` или `ipv6`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "ipv4" => Some(Self::Ipv4),
            "ipv6" => Some(Self::Ipv6),
            _ => None,
        }
    }

    pub fn matches(self, address: IpAddr) -> bool {
        match self {
            Self::Ipv4 => address.is_ipv4(),
            Self::Ipv6 => address.is_ipv6(),
        }
    }
}

/// Откуда профиль берёт один из своих списков.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListSource {
    /// Файлы в папке листов; их движок перечитывает при изменении.
    pub files: Vec<PathBuf>,
    /// Домены, записанные прямо в стратегии (ключи `*-domains`).
    pub inline: Vec<String>,
}

/// Откуда профиль берёт свои четыре списка.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProfileSources {
    pub hostlist: ListSource,
    pub hostlist_exclude: ListSource,
    pub ipset: ListSource,
    pub ipset_exclude: ListSource,
}

/// Один профиль: отбор потоков и цепочка воздействий на них.
#[derive(Clone, Debug)]
pub struct Profile {
    pub name: String,
    pub proto: Proto,
    /// Только потоки этой версии IP; `None` — любая.
    pub l3: Option<L3>,
    /// Порты назначения; пусто — любой порт.
    pub ports: Vec<PortRange>,
    /// Отбор датаграмм UDP по протоколу прикладного уровня; пусто — любой.
    pub l7: Vec<L7Filter>,
    pub hostlist: Option<Arc<HostList>>,
    pub hostlist_exclude: Option<Arc<HostList>>,
    pub ipset: Option<Arc<IpSet>>,
    pub ipset_exclude: Option<Arc<IpSet>>,
    /// Воздействия в порядке исполнения.
    pub actions: Vec<Action>,
    /// Профиль ведёт автолист: хосты из его файла считаются записанными в
    /// хостлист профиля.
    pub autolist: bool,
    /// Откуда прочитаны четыре списка профиля — чтобы перечитать их при изменении.
    pub sources: ProfileSources,
}

impl Profile {
    /// Есть ли у профиля хоть один хостлист — включающий или исключающий.
    pub fn has_hostlists(&self) -> bool {
        self.hostlist.is_some() || self.hostlist_exclude.is_some()
    }

    /// Версия IP адреса назначения подходит профилю.
    pub fn matches_l3(&self, address: IpAddr) -> bool {
        self.l3.is_none_or(|l3| l3.matches(address))
    }

    /// Порт назначения попадает под профиль.
    pub fn matches_port(&self, port: u16) -> bool {
        self.ports.is_empty() || self.ports.iter().any(|range| range.contains(port))
    }

    /// Адрес назначения не исключён и входит в ипсет, если тот задан.
    pub fn matches_address(&self, address: IpAddr) -> bool {
        self.ipset_exclude
            .as_ref()
            .is_none_or(|set| !set.contains(address))
            && self.ipset.as_ref().is_none_or(|set| set.contains(address))
    }

    /// Протокол прикладного уровня допущен фильтром `l7`.
    pub fn matches_l7(&self, l7: L7Filter) -> bool {
        self.l7.is_empty() || self.l7.contains(&l7)
    }

    /// Хост проходит по хостлистам профиля: его нет в исключениях, и он есть
    /// во включающем хостлисте, если тот задан. Профиль с автолистом считает
    /// автолист частью хостлиста; профиль, у которого заданы только исключения
    /// (или вообще нет хостлистов), проходит с любым хостом — так решает zapret.
    pub fn lists_host(&self, host: &[u8], autolist: &dyn Fn(&[u8]) -> bool) -> bool {
        if self
            .hostlist_exclude
            .as_ref()
            .is_some_and(|set| set.contains(host))
        {
            return false;
        }
        if let Some(list) = &self.hostlist {
            return list.contains(host) || (self.autolist && autolist(host));
        }
        if self.autolist {
            return autolist(host);
        }
        // Включающего хостлиста нет: профиль целиком по адресу, исключения проверены выше.
        true
    }
}

/// Пороги детектора.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DetectorConfig {
    /// Сколько неудач подряд приводят к записи в автолист.
    pub fail_threshold: u8,
    /// Окно серии неудач в миллисекундах: каждая следующая не позже чем через
    /// столько после предыдущей.
    pub fail_window_ms: u64,
    /// Сколько повторов запроса считать неудачей.
    pub retrans_threshold: u8,
}

impl Default for DetectorConfig {
    fn default() -> Self {
        Self {
            fail_threshold: 3,
            fail_window_ms: 60_000,
            retrans_threshold: 3,
        }
    }
}

/// Откуда обновлять листы — таблица `[update]` стратегии.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Update {
    /// Один лист: имя файла в папке листов и его адрес у репозитория.
    pub sources: Vec<Source>,
}

/// Лист, который `rabz update` скачивает заново.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub file: String,
    pub url: String,
}

/// Стратегия целиком.
#[derive(Clone, Debug)]
pub struct Strategy {
    pub name: String,
    pub profiles: Vec<Profile>,
    /// Папка, из которой прочитаны листы и где лежит автолист.
    pub lists_dir: PathBuf,
    /// Откуда обновлять листы; пусто — `rabz update` нечего предложить.
    pub update: Update,
    /// Файл автолиста; `None` — автолист не ведётся.
    pub autolist_file: Option<PathBuf>,
    pub detector: DetectorConfig,
    /// Сколько секунд живёт запись «адрес → имя» для правок окна
    /// (`--ipcache-lifetime` zapret2); `None` — как у оригинала без параметра.
    pub ipcache_lifetime: Option<u32>,
}

/// Срок жизни записи «адрес → имя» без `ipcache-lifetime` — как в zapret2.
pub const IPCACHE_LIFETIME: u32 = 7200;

impl Strategy {
    /// Читает файл стратегии; относительные пути считаются от его папки.
    ///
    /// `lists` — папка листов движка; `None` — папка `lists` от `base` стратегии.
    pub fn load(path: &Path, lists: Option<&Path>) -> Result<Self, String> {
        let text = read_text(path).map_err(|error| {
            format!("не удалось прочитать стратегию {}: {error}", path.display())
        })?;
        let base = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        Self::parse(&text, base, lists)
    }

    /// Разбирает текст стратегии. `base` — папка заготовок и шаблонов, `lists` —
    /// папка листов (`None` — `lists` от `base`).
    pub fn parse(text: &str, base: &Path, lists: Option<&Path>) -> Result<Self, String> {
        let root = crate::toml::parse(text).map_err(|error| error.to_string())?;
        let base = match root
            .table("files")
            .map(|files| string(files, "base", "files"))
            .transpose()?
            .flatten()
        {
            Some(dir) => base.join(dir),
            None => base.to_path_buf(),
        };
        let default_lists = base.join("lists");
        let lists = lists.unwrap_or(&default_lists);
        let mut cache = FileCache::default();
        let mut profiles = Vec::new();
        for (index, table) in root.tables("profile").iter().enumerate() {
            profiles.push(profile(table, index, &base, lists, &mut cache)?);
        }
        if profiles.is_empty() {
            return Err(
                "в стратегии нет ни одного профиля: нужен хотя бы один [[profile]]".to_owned(),
            );
        }
        let detector = match root.table("detector") {
            Some(table) => detector(table, lists)?,
            None => (DetectorConfig::default(), None),
        };
        let update = match root.table("update") {
            Some(table) => update(table)?,
            None => Update::default(),
        };
        let name = string(&root, "name", "")?.unwrap_or_else(|| "стратегия".to_owned());
        let ipcache_lifetime = match root.get("ipcache-lifetime") {
            None => None,
            Some(Entry::Value(Value::Int(seconds)))
                if (1..=i64::from(u32::MAX)).contains(seconds) =>
            {
                Some(*seconds as u32)
            }
            Some(_) => {
                return Err(
                    "«ipcache-lifetime» — срок жизни записи «адрес → имя» в секундах: целое положительное число"
                        .to_owned(),
                )
            }
        };
        Ok(Self {
            name,
            profiles,
            lists_dir: lists.to_path_buf(),
            update,
            autolist_file: detector.1,
            detector: detector.0,
            ipcache_lifetime,
        })
    }

    /// Стратегия из параметров командной строки, без файла.
    ///
    /// TCP-профиль отбирает запросы по хостлисту, а при `tcp_by_address` —
    /// ещё и по адресу назначения; UDP-профиль (если `udp_ports` задан) —
    /// датаграммы по адресу. Цепочка воздействий общая; воздействия, которые
    /// работают только с TCP, в UDP-профиль не попадают.
    pub fn from_options(
        name: &str,
        hostlist: Option<HostList>,
        ipset: Option<IpSet>,
        tcp_ports: Vec<PortRange>,
        tcp_by_address: bool,
        udp_ports: Vec<PortRange>,
        actions: Vec<Action>,
    ) -> Self {
        let hostlist = hostlist.map(Arc::new);
        let ipset = ipset.map(Arc::new);
        let udp_actions: Vec<Action> = actions
            .iter()
            .filter(|action| !action.kind.tcp_only())
            .cloned()
            .collect();
        let mut profiles = Vec::new();
        if !tcp_ports.is_empty() {
            if hostlist.is_some() {
                profiles.push(Profile {
                    name: "tcp по хостлисту".to_owned(),
                    proto: Proto::Tcp,
                    l3: None,
                    ports: tcp_ports.clone(),
                    l7: Vec::new(),
                    hostlist: hostlist.clone(),
                    hostlist_exclude: None,
                    ipset: None,
                    ipset_exclude: None,
                    actions: actions.clone(),
                    autolist: false,
                    sources: ProfileSources::default(),
                });
            }
            if tcp_by_address {
                profiles.push(Profile {
                    name: "tcp по адресу".to_owned(),
                    proto: Proto::Tcp,
                    l3: None,
                    ports: tcp_ports,
                    l7: Vec::new(),
                    hostlist: None,
                    hostlist_exclude: None,
                    ipset: ipset.clone(),
                    ipset_exclude: None,
                    actions: actions.clone(),
                    autolist: false,
                    sources: ProfileSources::default(),
                });
            }
        }
        if !udp_ports.is_empty() {
            profiles.push(Profile {
                name: "quic по адресу".to_owned(),
                proto: Proto::Udp,
                l3: None,
                ports: udp_ports,
                l7: Vec::new(),
                hostlist: None,
                hostlist_exclude: None,
                ipset,
                ipset_exclude: None,
                actions: udp_actions,
                autolist: false,
                sources: ProfileSources::default(),
            });
        }
        Self {
            name: name.to_owned(),
            profiles,
            lists_dir: PathBuf::from("."),
            update: Update::default(),
            autolist_file: None,
            detector: DetectorConfig::default(),
            ipcache_lifetime: None,
        }
    }

    /// Запоминает, из каких файлов прочитаны хостлист и ипсет стратегии,
    /// собранной из ключей запуска, — тогда движок перечитывает и их.
    pub fn with_list_files(mut self, hostlists: Vec<PathBuf>, ipsets: Vec<PathBuf>) -> Self {
        for profile in &mut self.profiles {
            if profile.hostlist.is_some() {
                profile.sources.hostlist.files = hostlists.clone();
            }
            if profile.ipset.is_some() {
                profile.sources.ipset.files = ipsets.clone();
            }
        }
        self
    }

    /// Та же стратегия с заново прочитанными файлами листов — для перечитывания
    /// без остановки движка.
    ///
    /// Профили, воздействия и их порядок остаются; меняются только списки
    /// профилей, у которых есть файлы. Список из доменов стратегии остаётся
    /// прежним. Если хоть один файл не читается — ошибка, и ничего не меняется:
    /// работают прежние листы.
    pub fn reload_lists(&self) -> Result<Self, String> {
        let mut cache = FileCache::default();
        let mut fresh = self.clone();
        for profile in &mut fresh.profiles {
            let name = profile.name.clone();
            let at = |message: String| format!("профиль «{name}»: {message}");
            let sources = std::mem::take(&mut profile.sources);
            if !sources.hostlist.files.is_empty() {
                profile.hostlist = cache
                    .hostlist(&sources.hostlist.files, &sources.hostlist.inline)
                    .map_err(&at)?;
            }
            if !sources.hostlist_exclude.files.is_empty() {
                profile.hostlist_exclude = cache
                    .hostlist(
                        &sources.hostlist_exclude.files,
                        &sources.hostlist_exclude.inline,
                    )
                    .map_err(&at)?;
            }
            if !sources.ipset.files.is_empty() {
                profile.ipset = cache.ipset(&sources.ipset.files).map_err(&at)?;
            }
            if !sources.ipset_exclude.files.is_empty() {
                profile.ipset_exclude = cache.ipset(&sources.ipset_exclude.files).map_err(&at)?;
            }
            profile.sources = sources;
        }
        Ok(fresh)
    }

    /// Файлы, из которых прочитаны листы стратегии, — каждый по одному разу.
    pub fn list_files(&self) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = Vec::new();
        for profile in &self.profiles {
            let sources = [
                &profile.sources.hostlist,
                &profile.sources.hostlist_exclude,
                &profile.sources.ipset,
                &profile.sources.ipset_exclude,
            ];
            for source in sources {
                for file in &source.files {
                    if !files.contains(file) {
                        files.push(file.clone());
                    }
                }
            }
        }
        files
    }

    /// Чем перечитанная стратегия отличается от этой: строка для журнала по
    /// каждому списку профиля, в который входит изменившийся файл.
    pub fn list_changes(&self, fresh: &Strategy, changed: &[PathBuf]) -> Vec<String> {
        let touched = |source: &ListSource| source.files.iter().any(|file| changed.contains(file));
        let mut lines = Vec::new();
        for (before, after) in self.profiles.iter().zip(&fresh.profiles) {
            let name = &before.name;
            let was = &before.sources;
            if touched(&was.hostlist) {
                lines.push(format!(
                    "профиль «{name}», хостлист: {} -> {} записей",
                    before.hostlist.as_ref().map_or(0, |list| list.len()),
                    after.hostlist.as_ref().map_or(0, |list| list.len())
                ));
            }
            if touched(&was.hostlist_exclude) {
                lines.push(format!(
                    "профиль «{name}», исключения хостлиста: {} -> {} записей",
                    before
                        .hostlist_exclude
                        .as_ref()
                        .map_or(0, |list| list.len()),
                    after.hostlist_exclude.as_ref().map_or(0, |list| list.len())
                ));
            }
            if touched(&was.ipset) {
                lines.push(format!(
                    "профиль «{name}», ипсет: {} -> {} записей",
                    before.ipset.as_ref().map_or(0, |set| set.len()),
                    after.ipset.as_ref().map_or(0, |set| set.len())
                ));
            }
            if touched(&was.ipset_exclude) {
                lines.push(format!(
                    "профиль «{name}», исключения ипсета: {} -> {} записей",
                    before.ipset_exclude.as_ref().map_or(0, |set| set.len()),
                    after.ipset_exclude.as_ref().map_or(0, |set| set.len())
                ));
            }
        }
        lines
    }

    /// Есть ли в стратегии правки окна (`Youtube WS`): с ними потокам нужны
    /// пустые пакеты, рукопожатие сервера и кэш адресов.
    pub fn has_window(&self) -> bool {
        self.profiles
            .iter()
            .any(|profile| profile.actions.iter().any(|action| action.kind.is_window()))
    }

    /// Что перехватывать: объединение портов всех профилей и признаки, нужные
    /// детектору, счётчикам пакетов и правкам окна.
    pub fn capture(&self) -> Capture {
        let mut capture = Capture::default();
        let window = self.has_window();
        if window {
            // Правки окна (`--wf-tcp-empty=1` zapret2): пустые пакеты исходящего
            // направления и рукопожатие сервера.
            capture.empty = true;
            capture.synack = true;
        }
        for profile in &self.profiles {
            let ports = match profile.proto {
                Proto::Tcp => &mut capture.tcp,
                Proto::Udp => &mut capture.udp,
            };
            if profile.ports.is_empty() {
                Capture::add(ports, ANY_PORT);
            } else {
                for range in &profile.ports {
                    Capture::add(ports, *range);
                }
            }
            if profile.actions.iter().any(|action| {
                action.standard.out_range.counts_packets()
                    || action.standard.in_range.counts_packets()
            }) {
                capture.syn = true;
            }
            if profile.autolist {
                capture.inbound = true;
            }
        }
        capture
    }
}

/// Краткое описание профиля для отчёта: порты, отбор, цепочка воздействий.
pub fn describe(profile: &Profile) -> String {
    let ports: Vec<String> = profile.ports.iter().map(ToString::to_string).collect();
    let ports = if ports.is_empty() {
        "любые порты".to_owned()
    } else {
        ports.join(",")
    };

    let mut select = Vec::new();
    if let Some(list) = &profile.hostlist {
        select.push(format!("хостлист, {} записей", list.len()));
    }
    if let Some(list) = &profile.hostlist_exclude {
        select.push(format!("кроме хостов из {} записей", list.len()));
    }
    if let Some(set) = &profile.ipset {
        select.push(format!("ипсет, {} записей", set.len()));
    }
    if let Some(set) = &profile.ipset_exclude {
        select.push(format!("кроме адресов из {} записей", set.len()));
    }
    match profile.l3 {
        None => {}
        Some(L3::Ipv4) => select.push("только ipv4".to_owned()),
        Some(L3::Ipv6) => select.push("только ipv6".to_owned()),
    }
    if !profile.l7.is_empty() {
        let names: Vec<&str> = profile
            .l7
            .iter()
            .map(|l7| match l7 {
                L7Filter::Http => "http",
                L7Filter::Tls => "tls",
                L7Filter::Quic => "quic",
                L7Filter::Discord => "discord",
                L7Filter::Stun => "stun",
                L7Filter::Unknown => "unknown",
            })
            .collect();
        select.push(format!("протокол {}", names.join(",")));
    }
    if select.is_empty() {
        select.push("любой поток".to_owned());
    }

    let mut action = Vec::new();
    for at in &profile.actions {
        action.push(describe_action(at));
    }
    if profile.autolist {
        action.push("автолист".to_owned());
    }
    let action = if action.is_empty() {
        "без воздействия".to_owned()
    } else {
        action.join("; ")
    };
    format!(
        "{} [{} {ports}] — отбор: {}; воздействие: {}",
        profile.name,
        if profile.proto == Proto::Tcp {
            "tcp"
        } else {
            "udp"
        },
        select.join("; "),
        action
    )
}

/// Воздействие одной строкой: вид со своими аргументами, затем дурение и пределы.
fn describe_action(action: &Action) -> String {
    let args = &action.args;
    let mut text = match action.kind {
        ActionKind::Fake => {
            let mut sources: Vec<String> = args
                .blobs
                .iter()
                .map(|blob| {
                    if blob.as_slice() == crate::tlsfake::BUILTIN {
                        "встроенный ClientHello".to_owned()
                    } else if blob.as_slice() == crate::tlsfake::HTTP_BUILTIN {
                        "встроенный HTTP".to_owned()
                    } else {
                        format!("{} байт", blob.len())
                    }
                })
                .collect();
            if sources.is_empty() {
                sources.push("умолчания".to_owned());
            }
            format!("фейки ({})", sources.join(", "))
        }
        ActionKind::Multisplit => format!("разрез {}", positions(&args.positions)),
        ActionKind::Multidisorder => {
            format!("разрез в обратном порядке {}", positions(&args.positions))
        }
        ActionKind::Fakedsplit => {
            let mut text = format!("разрез с фейками {}", positions(&args.positions));
            let off: Vec<String> = args
                .nofake
                .iter()
                .enumerate()
                .filter(|(_, off)| **off)
                .map(|(index, _)| (index + 1).to_string())
                .collect();
            if !off.is_empty() {
                text.push_str(&format!(", без фейка {}", off.join(",")));
            }
            text
        }
        ActionKind::Hostfakesplit => {
            let mut text = "разрез по имени хоста".to_owned();
            if let Some(host) = &args.host {
                text.push_str(&format!(" ({host})"));
            }
            if let Some(midhost) = &args.midhost {
                text.push_str(&format!(", имя режется в {midhost}"));
            }
            text
        }
        ActionKind::Syndata => format!("SYN с данными {} байт", args.syndata.len()),
        ActionKind::Send => "копия запроса".to_owned(),
        ActionKind::Udplen => format!("длина датаграммы {:+}", args.increment),
        ActionKind::QuicUpgrade => "переход на QUIC 2".to_owned(),
        ActionKind::Wssize => {
            let mut text = String::from("правка окна");
            if let Some(wsize) = args.wsize {
                text.push_str(&format!(" (окно {wsize}"));
                if let Some(scale) = args.scale {
                    text.push_str(&format!(", множитель {scale}"));
                }
                text.push(')');
            } else if let Some(scale) = args.scale {
                text.push_str(&format!(" (множитель {scale})"));
            }
            text
        }
        ActionKind::WssizeCompensate => "множитель окна в пустых ACK".to_owned(),
        ActionKind::WssizeFirstRetry => "подставной сброс первого ClientHello".to_owned(),
    };
    if !args.overlap.is_empty() {
        text.push_str(&format!(", перекрытие {} байт", args.overlap.len()));
    }
    if let Some(ttl) = args.fake_ttl {
        text.push_str(&format!(", TTL фейка {ttl}"));
    }
    let standard = &action.standard;
    if standard.repeats != 1 {
        text.push_str(&format!(" ×{}", standard.repeats));
    }
    let mut fooling = Vec::new();
    if let Some(delta) = standard.tcp_ts {
        fooling.push(format!("по таймштампу {delta:+}"));
    }
    match (standard.tcp_seq, standard.tcp_ack) {
        (None, None) => {}
        (seq, ack) => {
            let show = |value: Option<i32>, what: &str| {
                value.map_or_else(String::new, |value| format!("{what} {value:+}"))
            };
            let mut parts: Vec<String> = [show(seq, "номер"), show(ack, "подтверждение")]
                .into_iter()
                .filter(|part| !part.is_empty())
                .collect();
            if parts.is_empty() {
                parts.push("задано".to_owned());
            }
            fooling.push(format!("по номеру ({})", parts.join(", ")));
        }
    }
    if standard.tcp_ts_up {
        fooling.push("с поднятым таймштампом".to_owned());
    }
    if standard.tcp_md5 {
        fooling.push("подписью MD5".to_owned());
    }
    if !fooling.is_empty() {
        text.push_str(&format!(", дурение {}", fooling.join(", ")));
    }
    if standard.ip_id != IpIdMode::Seq {
        text.push_str(&format!(", ip_id {}", standard.ip_id.name()));
    }
    if standard.payload != action.kind.default_payload() {
        text.push_str(&format!(", вид нагрузки {}", standard.payload));
    }
    if standard.out_range != Range::Always {
        text.push_str(&format!(", предел {}", standard.out_range));
    }
    if standard.in_range != Range::Never {
        text.push_str(&format!(", предел ответов {}", standard.in_range));
    }
    text
}

/// Позиции разреза одной строкой.
fn positions(positions: &[SplitPos]) -> String {
    positions
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// Весь диапазон портов — для профиля без ключа `ports`.
const ANY_PORT: PortRange = PortRange {
    first: 0,
    last: u16::MAX,
};

/// Читает текст файла в UTF-8; некорректные байты заменяются.
pub fn read_text(path: &Path) -> std::io::Result<String> {
    let bytes = std::fs::read(path)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Склеивает тексты файлов; между ними ставится перевод строки.
pub fn read_files(paths: &[PathBuf], what: &str) -> Result<String, String> {
    let mut text = String::new();
    for path in paths {
        let content = read_text(path)
            .map_err(|error| format!("не удалось прочитать {what} {}: {error}", path.display()))?;
        text.push_str(&content);
        text.push('\n');
    }
    Ok(text)
}

/// Прочитанные листы: одинаковые наборы файлов читаются один раз и разделяются
/// профилями — ипсет на десятки тысяч записей встречается в четырёх профилях.
#[derive(Default)]
struct FileCache {
    hostlists: Vec<(String, Arc<HostList>)>,
    ipsets: Vec<(String, Arc<IpSet>)>,
}

impl FileCache {
    fn hostlist(
        &mut self,
        paths: &[PathBuf],
        inline: &[String],
    ) -> Result<Option<Arc<HostList>>, String> {
        if paths.is_empty() && inline.is_empty() {
            return Ok(None);
        }
        let key = paths
            .iter()
            .map(|path| path.to_string_lossy())
            .collect::<Vec<_>>()
            .join("\n");
        if inline.is_empty() {
            if let Some((_, list)) = self.hostlists.iter().find(|(seen, _)| *seen == key) {
                return Ok(Some(Arc::clone(list)));
            }
        }
        let mut text = read_files(paths, "хостлист")?;
        for domain in inline {
            text.push_str(domain);
            text.push('\n');
        }
        let list = Arc::new(HostList::from_text(&text));
        if inline.is_empty() {
            self.hostlists.push((key, Arc::clone(&list)));
        }
        Ok(Some(list))
    }

    fn ipset(&mut self, paths: &[PathBuf]) -> Result<Option<Arc<IpSet>>, String> {
        if paths.is_empty() {
            return Ok(None);
        }
        let key = paths
            .iter()
            .map(|path| path.to_string_lossy())
            .collect::<Vec<_>>()
            .join("\n");
        if let Some((_, list)) = self.ipsets.iter().find(|(seen, _)| *seen == key) {
            return Ok(Some(Arc::clone(list)));
        }
        let list = Arc::new(IpSet::from_text(&read_files(paths, "ипсет")?));
        self.ipsets.push((key, Arc::clone(&list)));
        Ok(Some(list))
    }
}

/// Ключи таблицы `[[profile]]`.
const PROFILE_KEYS: [&str; 13] = [
    "name",
    "proto",
    "l3",
    "ports",
    "l7",
    "hostlist",
    "hostlist-domains",
    "hostlist-exclude",
    "hostlist-exclude-domains",
    "ipset",
    "ipset-exclude",
    "autolist",
    "desync",
];

fn profile(
    table: &Table,
    index: usize,
    base: &Path,
    lists: &Path,
    cache: &mut FileCache,
) -> Result<Profile, String> {
    let name = string(table, "name", "")?.unwrap_or_else(|| format!("профиль {}", index + 1));
    let at = |message: String| format!("профиль «{name}»: {message}");
    let proto = match string(table, "proto", "")?.as_deref() {
        Some("tcp") => Proto::Tcp,
        Some("udp") => Proto::Udp,
        _ => return Err(at("не задан «proto»: нужен «tcp» или «udp»".to_owned())),
    };
    if table.table("desync").is_some() {
        return Err(at(
            "раздел [profile.desync] — формат стратегий 1.10.4. Воздействия задаются массивом \
             [[profile.desync]] с ключом action — как --lua-desync в zapret2"
                .to_owned(),
        ));
    }
    unknown_keys(table, &PROFILE_KEYS, &at)?;
    let mut ports = Vec::new();
    for text in string_list(table, "ports", "")? {
        let range = PortRange::parse(&text).ok_or_else(|| {
            at(format!(
                "не разобрать порт «{text}»: нужно число или диапазон «1024-65535»"
            ))
        })?;
        Capture::add(&mut ports, range);
    }
    let l3 = match string(table, "l3", "")?.as_deref() {
        None => None,
        Some(text) => Some(
            L3::parse(text)
                .ok_or_else(|| at(format!("неизвестная версия «{text}» в «l3»: ipv4 или ipv6")))?,
        ),
    };
    let mut l7 = Vec::new();
    for text in string_list(table, "l7", "")? {
        let filter = L7Filter::parse(&text).ok_or_else(|| {
            at(format!(
                "неизвестный протокол «{text}» в «l7»: quic, discord, stun, unknown, http, tls"
            ))
        })?;
        if !l7.contains(&filter) {
            l7.push(filter);
        }
    }
    let hostlist_files = paths(table, "hostlist", lists)?;
    let inline = string_list(table, "hostlist-domains", "")?;
    let hostlist = cache.hostlist(&hostlist_files, &inline).map_err(&at)?;
    // Исключения — файлами и доменами прямо в стратегии.
    let exclude = paths(table, "hostlist-exclude", lists)?;
    let inline_exclude = string_list(table, "hostlist-exclude-domains", "")?;
    let hostlist_exclude = cache.hostlist(&exclude, &inline_exclude).map_err(&at)?;
    let ipset_files = paths(table, "ipset", lists)?;
    let ipset = cache.ipset(&ipset_files).map_err(&at)?;
    let ipset_exclude_files = paths(table, "ipset-exclude", lists)?;
    let ipset_exclude = cache.ipset(&ipset_exclude_files).map_err(&at)?;
    let mut actions = Vec::new();
    for (number, table) in table.tables("desync").iter().enumerate() {
        let numbered = |message: String| at(format!("воздействие {}: {message}", number + 1));
        let action = action(table, &numbered, base)?;
        if action.kind.tcp_only() && proto == Proto::Udp {
            return Err(numbered(format!(
                "«{}» работает только с TCP, а профиль — udp",
                action.kind.name()
            )));
        }
        if action.kind.udp_only() && proto == Proto::Tcp {
            return Err(numbered(format!(
                "«{}» работает только с UDP, а профиль — tcp",
                action.kind.name()
            )));
        }
        action.validate().map_err(&numbered)?;
        actions.push(action);
    }
    if actions.is_empty() {
        return Err(at(
            "нет ни одного воздействия: нужен хотя бы один [[profile.desync]]".to_owned(),
        ));
    }
    if actions.len() > MAX_ACTIONS {
        return Err(at(format!(
            "воздействий {} больше {MAX_ACTIONS}",
            actions.len()
        )));
    }
    let autolist = flag(table, "autolist", "")?.unwrap_or(false);
    Ok(Profile {
        name,
        proto,
        l3,
        ports,
        l7,
        hostlist,
        hostlist_exclude,
        ipset,
        ipset_exclude,
        actions,
        autolist,
        sources: ProfileSources {
            hostlist: ListSource {
                files: hostlist_files,
                inline,
            },
            hostlist_exclude: ListSource {
                files: exclude,
                inline: inline_exclude,
            },
            ipset: ListSource {
                files: ipset_files,
                inline: Vec::new(),
            },
            ipset_exclude: ListSource {
                files: ipset_exclude_files,
                inline: Vec::new(),
            },
        },
    })
}

/// Стандартные аргументы воздействия — общие для всех видов.
const STANDARD_KEYS: [&str; 12] = [
    "action",
    "repeats",
    "tcp-ts",
    "tcp-seq",
    "tcp-ack",
    "tcp-ts-up",
    "tcp-md5",
    "ip-id",
    "payload",
    "dir",
    "out-range",
    "in-range",
];

/// Все свои аргументы — чтобы отличить неизвестный ключ от аргумента другого вида.
const OWN_KEYS: [&str; 18] = [
    "blob",
    "tls-mod",
    "fake-ttl",
    "fake-len",
    "split-pos",
    "seqovl",
    "seqovl-pattern",
    "fakedsplit-pattern",
    "nofake",
    "hostfakesplit-host",
    "midhost",
    "fake-syndata",
    "increment",
    "min",
    "max",
    "pattern",
    "wsize",
    "scale",
];

/// Свои аргументы, имеющие смысл у вида воздействия.
fn own_keys(kind: ActionKind) -> &'static [&'static str] {
    match kind {
        ActionKind::Fake => &["blob", "tls-mod", "fake-ttl", "fake-len"],
        ActionKind::Multisplit => &["split-pos", "seqovl", "seqovl-pattern"],
        ActionKind::Multidisorder => &["split-pos"],
        ActionKind::Fakedsplit => &[
            "split-pos",
            "seqovl",
            "seqovl-pattern",
            "fakedsplit-pattern",
            "nofake",
        ],
        ActionKind::Hostfakesplit => &["hostfakesplit-host", "midhost"],
        ActionKind::Syndata => &["fake-syndata"],
        ActionKind::Send | ActionKind::QuicUpgrade => &[],
        ActionKind::Udplen => &["increment", "min", "max", "pattern"],
        ActionKind::Wssize => &["wsize", "scale"],
        ActionKind::WssizeCompensate | ActionKind::WssizeFirstRetry => &[],
    }
}

/// Одно воздействие из `[[profile.desync]]`.
fn action(table: &Table, at: &dyn Fn(String) -> String, base: &Path) -> Result<Action, String> {
    let Some(kind_name) = string(table, "action", "")? else {
        return Err(at("не задан «action» — вид воздействия".to_owned()));
    };
    let Some(kind) = ActionKind::parse(&kind_name) else {
        return Err(at(format!(
            "неизвестное воздействие «{kind_name}»: есть {}",
            ActionKind::names().collect::<Vec<_>>().join(", ")
        )));
    };
    let own = own_keys(kind);
    for (key, _) in table.entries() {
        let key = key.as_str();
        if STANDARD_KEYS.contains(&key) || own.contains(&key) {
            continue;
        }
        if OWN_KEYS.contains(&key) {
            let note = if matches!(key, "seqovl" | "seqovl-pattern")
                && kind == ActionKind::Multidisorder
            {
                " (перекрытие по маркеру в multidisorder движок не поддерживает)"
            } else {
                ""
            };
            return Err(at(format!(
                "аргумент «{key}» не относится к воздействию «{kind_name}»{note}"
            )));
        }
        return Err(at(format!("неизвестный ключ «{key}»")));
    }

    let mut action = Action::new(kind);
    let standard = &mut action.standard;
    if let Some(repeats) = count(table, "repeats")? {
        standard.repeats = u8::try_from(repeats)
            .map_err(|_| at(format!("число повторов {repeats} больше 255")))?;
    }
    standard.tcp_ts = signed(table, "tcp-ts")?;
    standard.tcp_seq = signed(table, "tcp-seq")?;
    standard.tcp_ack = signed(table, "tcp-ack")?;
    standard.tcp_ts_up = flag(table, "tcp-ts-up", "")?.unwrap_or(false);
    standard.tcp_md5 = flag(table, "tcp-md5", "")?.unwrap_or(false);
    // Без своего `ip-id` — умолчание вида воздействия.
    standard.ip_id = match string(table, "ip-id", "")? {
        None => kind.default_ip_id(),
        Some(text) => IpIdMode::parse(&text).ok_or_else(|| {
            at(format!(
                "неизвестный режим ip_id «{text}»: seq, zero, rnd или none"
            ))
        })?,
    };
    if let Some(filter) = payload_filter(table)? {
        standard.payload = filter;
    }
    // Движок воздействует только на исходящие пакеты — единственное направление,
    // которое использует сборка.
    if let Some(dir) = string(table, "dir", "")? {
        if dir != "out" {
            return Err(at(format!(
                "направление «{dir}» не поддерживается: движок воздействует на исходящие пакеты (dir = \"out\")"
            )));
        }
    }
    standard.out_range = range(table, "out-range")?.unwrap_or(Range::Always);
    standard.in_range = range(table, "in-range")?.unwrap_or(Range::Never);

    let args = &mut action.args;
    match kind {
        ActionKind::Fake => {
            args.blobs = blobs(table, "blob", base)?;
            if args.blobs.is_empty() {
                return Err(at("нужно «blob» — заготовка фейка".to_owned()));
            }
            // Правки заготовки: `sni=` и `rndsni` — к последней заготовке сразу,
            // `rnd` и `dupsid` — к каждому запросу.
            let mut sni = None;
            let mut random_sni = false;
            let mods = string_list(table, "tls-mod", "")?;
            for item in mods.iter().flat_map(|item| item.split(',')) {
                match item.trim() {
                    "" | "none" => {}
                    "rnd" => args.tls_mod.rnd = true,
                    "dupsid" => args.tls_mod.dup_sid = true,
                    "sni" => {
                        return Err(at("sni в tls-mod требует имени: sni=имя".to_owned()));
                    }
                    item if item.starts_with("sni=") => sni = Some(&item[4..]),
                    "rndsni" => random_sni = true,
                    other => {
                        return Err(at(format!(
                            "неизвестная правка фейка «{other}»: есть none, rnd, rndsni, dupsid и sni=имя"
                        )));
                    }
                }
            }
            let fake = args.blobs.last_mut().expect("заготовка есть");
            if random_sni {
                crate::tlsfake::random_sni(fake, &mut crate::rng::Rng::from_entropy()).ok_or_else(
                    || at("rndsni в tls-mod: заготовка — не ClientHello с именем".to_owned()),
                )?;
            }
            if let Some(sni) = sni {
                if sni.is_empty() || sni.len() > 63 || !sni.is_ascii() {
                    return Err(at(
                        "sni= в tls-mod: имя хоста из 1..=63 знаков ASCII".to_owned()
                    ));
                }
                crate::tlsfake::set_sni(fake, sni.as_bytes()).ok_or_else(|| {
                    at("sni= в tls-mod: заготовка — не ClientHello с именем".to_owned())
                })?;
            }
            args.fake_ttl = count(table, "fake-ttl")?
                .filter(|&ttl| ttl != 0)
                .map(|ttl| ttl as u8);
            args.fake_len = count(table, "fake-len")?.unwrap_or(0);
        }
        ActionKind::Multisplit | ActionKind::Multidisorder | ActionKind::Fakedsplit => {
            // Без позиций оригинал режет после второго байта.
            args.positions = split_positions(table, "split-pos")?;
            if args.positions.is_empty() {
                args.positions = vec![SplitPos::after(2)];
            }
            if kind != ActionKind::Multidisorder {
                let overlap = count(table, "seqovl")?.unwrap_or(0);
                let pattern = match string(table, "seqovl-pattern", "")? {
                    Some(spec) => blob_spec(&spec, base, "шаблон перекрытия")?,
                    None => Vec::new(),
                };
                args.overlap = overlap_from(&pattern, overlap);
            }
            if kind == ActionKind::Fakedsplit {
                args.fakedsplit_pattern = match string(table, "fakedsplit-pattern", "")? {
                    Some(spec) => blob_spec(&spec, base, "шаблон fakedsplit")?,
                    None => Vec::new(),
                };
                for item in string_list(table, "nofake", "")? {
                    let number: u8 = item
                        .trim()
                        .parse()
                        .map_err(|_| at(format!("не разобрать nofake «{item}»: 1, 2, 3 или 4")))?;
                    if !(1..=4).contains(&number) {
                        return Err(at(format!("nofake {number} вне диапазона 1..=4")));
                    }
                    args.nofake[usize::from(number) - 1] = true;
                }
            }
        }
        ActionKind::Hostfakesplit => {
            args.host = string(table, "hostfakesplit-host", "")?;
            if let Some(text) = string(table, "midhost", "")? {
                args.midhost = Some(SplitPos::parse(&text).ok_or_else(|| {
                    at(format!(
                        "не разобрать midhost «{text}»: маркер ({}) со смещением, например midsld-1",
                        Marker::names().collect::<Vec<_>>().join(", ")
                    ))
                })?);
            }
        }
        ActionKind::Syndata => {
            if let Some(spec) = string(table, "fake-syndata", "")? {
                args.syndata = blob_spec(&spec, base, "данные SYN")?;
            }
        }
        ActionKind::Udplen => {
            args.increment = signed(table, "increment")?.unwrap_or(args.increment);
            args.min = count(table, "min")?.unwrap_or(0);
            args.max = count(table, "max")?.unwrap_or(0);
            if args.max < args.min {
                return Err(at(format!(
                    "предел длины {}–{}: минимальный больше максимального",
                    args.min, args.max
                )));
            }
            if let Some(spec) = string(table, "pattern", "")? {
                args.pattern = blob_spec(&spec, base, "узор udplen")?;
            }
        }
        ActionKind::Wssize => {
            // Без аргумента окно (множитель) не правится — как в zapret2.
            args.wsize = count(table, "wsize")?
                .map(u16::try_from)
                .transpose()
                .map_err(|_| at("окно должно быть не больше 65535".to_owned()))?;
            args.scale = count(table, "scale")?
                .map(u8::try_from)
                .transpose()
                .map_err(|_| at("множитель окна должен быть не больше 255".to_owned()))?;
        }
        ActionKind::Send
        | ActionKind::QuicUpgrade
        | ActionKind::WssizeCompensate
        | ActionKind::WssizeFirstRetry => {}
    }
    Ok(action)
}

/// Читает таблицу `[update]`: `base-url` — адрес папки репозитория, остальные записи —
/// «имя файла в папке листов»: «путь у репозитория».
fn update(table: &Table) -> Result<Update, String> {
    let at = |message: String| format!("таблица «update»: {message}");
    let base = string(table, "base-url", "update")?
        .ok_or_else(|| at("нужен «base-url» — адрес папки репозитория".to_owned()))?;
    let base = base.trim().trim_end_matches('/');
    let mut sources = Vec::new();
    for (file, entry) in table.entries() {
        if file == "base-url" {
            continue;
        }
        let Entry::Value(Value::Str(path)) = entry else {
            return Err(at(format!(
                "«{file}» должен быть путём файла у репозитория, строкой в кавычках"
            )));
        };
        sources.push(Source {
            file: file.clone(),
            url: format!("{}/{}", base, path.trim().trim_start_matches('/')),
        });
    }
    Ok(Update { sources })
}

/// Пороги детектора и файл автолиста (от папки листов `lists`).
fn detector(table: &Table, lists: &Path) -> Result<(DetectorConfig, Option<PathBuf>), String> {
    let mut config = DetectorConfig::default();
    config.fail_threshold =
        count(table, "fail-threshold")?.unwrap_or(config.fail_threshold.into()) as u8;
    config.fail_window_ms = count(table, "fail-window")?
        .unwrap_or((config.fail_window_ms / 1000) as usize) as u64
        * 1000;
    config.retrans_threshold =
        count(table, "retrans-threshold")?.unwrap_or(config.retrans_threshold.into()) as u8;
    if config.fail_threshold == 0 || config.retrans_threshold == 0 {
        return Err("пороги детектора должны быть не меньше единицы".to_owned());
    }
    let autolist = string(table, "autolist", "detector")?.map(|file| lists.join(file));
    Ok((config, autolist))
}

// --- Чтение значений таблицы с проверкой типов ---------------------------------

fn type_error(key: &str, context: &str, expected: &str) -> String {
    if context.is_empty() {
        format!("ключ «{key}»: ожидается {expected}")
    } else {
        format!("ключ «{key}» в «{context}»: ожидается {expected}")
    }
}

fn string(table: &Table, key: &str, context: &str) -> Result<Option<String>, String> {
    match table.get(key) {
        None => Ok(None),
        Some(Entry::Value(Value::Str(text))) => Ok(Some(text.clone())),
        Some(_) => Err(type_error(key, context, "строка")),
    }
}

/// Неотрицательное целое.
fn count(table: &Table, key: &str) -> Result<Option<usize>, String> {
    match table.get(key) {
        None => Ok(None),
        Some(Entry::Value(Value::Int(value))) => usize::try_from(*value)
            .map(Some)
            .map_err(|_| format!("ключ «{key}»: нужно неотрицательное число")),
        Some(_) => Err(type_error(key, "", "целое число")),
    }
}

/// Целое со знаком — сдвиги дурения бывают и отрицательными.
fn signed(table: &Table, key: &str) -> Result<Option<i32>, String> {
    match table.get(key) {
        None => Ok(None),
        Some(Entry::Value(Value::Int(value))) => i32::try_from(*value)
            .map(Some)
            .map_err(|_| format!("ключ «{key}»: нужно целое число в пределах i32")),
        Some(_) => Err(type_error(key, "", "целое число")),
    }
}

fn flag(table: &Table, key: &str, context: &str) -> Result<Option<bool>, String> {
    match table.get(key) {
        None => Ok(None),
        Some(Entry::Value(Value::Bool(value))) => Ok(Some(*value)),
        Some(_) => Err(type_error(key, context, "true или false")),
    }
}

/// Список строк: массив или одно значение.
fn string_list(table: &Table, key: &str, context: &str) -> Result<Vec<String>, String> {
    let items: &[Value] = match table.get(key) {
        None => return Ok(Vec::new()),
        Some(Entry::Value(Value::Str(text))) => return Ok(vec![text.clone()]),
        // Одиночное число — тоже строка: так пишут одиночный порт.
        Some(Entry::Value(Value::Int(number))) => return Ok(vec![number.to_string()]),
        Some(Entry::Value(Value::Array(items))) => items,
        Some(_) => return Err(type_error(key, context, "массив строк")),
    };
    items
        .iter()
        .map(|item| match item {
            Value::Str(text) => Ok(text.clone()),
            Value::Int(number) => Ok(number.to_string()),
            _ => Err(type_error(key, context, "массив строк")),
        })
        .collect()
}

/// Ключи таблицы, которых нет в `known`, — ошибка: опечатка не должна теряться молча.
fn unknown_keys(
    table: &Table,
    known: &[&str],
    at: &dyn Fn(String) -> String,
) -> Result<(), String> {
    for (key, _) in table.entries() {
        if !known.contains(&key.as_str()) {
            return Err(at(format!("неизвестный ключ «{key}»")));
        }
    }
    Ok(())
}

/// Имена всех видов нагрузки — для сообщений об ошибке.
fn payload_names() -> String {
    crate::config::PayloadKind::ALL
        .iter()
        .map(|kind| kind.name())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Фильтр вида нагрузки: список видов через запятую (строкой или массивом),
/// `all` или `known`. `None` — ключа нет.
fn payload_filter(table: &Table) -> Result<Option<PayloadFilter>, String> {
    let Some(entry) = table.get("payload") else {
        return Ok(None);
    };
    let items = match entry {
        Entry::Value(Value::Str(text)) => vec![text.clone()],
        Entry::Value(Value::Array(items)) => items
            .iter()
            .map(|item| match item {
                Value::Str(text) => Ok(text.clone()),
                _ => Err(type_error("payload", "", "строка или массив строк")),
            })
            .collect::<Result<Vec<String>, String>>()?,
        _ => return Err(type_error("payload", "", "строка или массив строк")),
    };
    let names: Vec<String> = items
        .iter()
        .flat_map(|item| item.split(','))
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty())
        .collect();
    if names.is_empty() {
        return Ok(Some(PayloadFilter::NONE));
    }
    PayloadFilter::parse(&names.join(","))
        .map(Some)
        .ok_or_else(|| {
            format!(
                "неизвестный вид нагрузки в «payload»: есть {}, all, known",
                payload_names()
            )
        })
}

/// Предел по направлению — `out-range` и `in-range`.
fn range(table: &Table, key: &str) -> Result<Option<Range>, String> {
    match string(table, key, "")? {
        None => Ok(None),
        Some(text) => Range::parse(&text).map(Some).ok_or_else(|| {
            format!("не разобрать предел «{text}» в «{key}»: a, x или -n4, -d4, -s100")
        }),
    }
}

/// Пути из списка строк, присоединённые к `dir` (абсолютный берётся как есть).
fn paths(table: &Table, key: &str, base: &Path) -> Result<Vec<PathBuf>, String> {
    Ok(string_list(table, key, "")?
        .into_iter()
        .map(|text| base.join(text))
        .collect())
}

fn read_blob(path: &Path, what: &str) -> Result<Vec<u8>, String> {
    let bytes = std::fs::read(path)
        .map_err(|error| format!("не удалось прочитать {what} {}: {error}", path.display()))?;
    if bytes.len() > MAX_FAKE_LEN {
        return Err(format!(
            "{what} {} длиной {} байт больше {MAX_FAKE_LEN}",
            path.display(),
            bytes.len()
        ));
    }
    Ok(bytes)
}

/// Список заготовок воздействия: файл относительно `base`, байты `0x…` или
/// встроенный фейк запрета — `!` (ClientHello TLS) и `!http` (запрос HTTP).
fn blobs(table: &Table, key: &str, base: &Path) -> Result<Vec<Vec<u8>>, String> {
    string_list(table, key, "")?
        .into_iter()
        .map(|spec| {
            let what = format!("заготовка {key}");
            match spec.trim() {
                "!" => Ok(crate::tlsfake::BUILTIN.to_vec()),
                "!http" => Ok(crate::tlsfake::HTTP_BUILTIN.to_vec()),
                spec => blob_spec(spec, base, &what),
            }
        })
        .collect()
}

/// Позиции разреза: числа и маркеры запроса в одном списке, в порядке задания;
/// список можно записать и одной строкой через запятую.
fn split_positions(table: &Table, key: &str) -> Result<Vec<SplitPos>, String> {
    string_list(table, key, "")?
        .into_iter()
        .flat_map(|item| {
            item.split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .map(|item| {
            SplitPos::parse(&item).ok_or_else(|| {
                format!(
                    "не разобрать позицию разреза «{item}»: число или маркер ({}) со смещением, например midsld+1",
                    Marker::names().collect::<Vec<_>>().join(", ")
                )
            })
        })
        .collect()
}

/// Заготовка: файл относительно `base` либо байты прямо в значении — `0x…`,
/// как у zapret.
fn blob_spec(spec: &str, base: &Path, what: &str) -> Result<Vec<u8>, String> {
    let Some(hex) = spec.trim().strip_prefix("0x") else {
        return read_blob(&base.join(spec.trim()), what);
    };
    let bad = || format!("{what}: не разобрать hex «{spec}»");
    if !hex.is_ascii() || hex.len() % 2 != 0 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let bytes: Vec<u8> = hex
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap_or(""), 16))
        .collect::<Result<_, _>>()
        .map_err(|_| bad())?;
    if bytes.len() > MAX_FAKE_LEN {
        return Err(format!(
            "{what} длиной {} байт больше {MAX_FAKE_LEN}",
            bytes.len()
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests;
