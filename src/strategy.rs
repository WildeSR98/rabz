//! Стратегия: набор профилей и общие настройки, прочитанные из файла.
//!
//! Файл стратегии — TOML. Для потока берётся первый подошедший профиль, поэтому
//! порядок профилей в файле — это порядок проверки. Заготовки фейков и шаблоны
//! считаются от папки самого файла, если в `[files]` не задан другой `base`.
//! Листы и автолист — от папки листов, которую задают настройки движка; без
//! неё — это `lists` от `base` стратегии.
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
//! [profile.desync]
//! mode = ["fake", "multisplit"]  # по умолчанию ["fake"]; ещё multidisorder, fakedsplit,
//!                                # hostfakesplit и syndata (SYN с данными)
//! repeats = 8
//! fake-tls = ["bin/tls_clienthello_www_google_com.bin", "0x00", "!"]   # файл, байты в значении
//!                                                                     # или встроенный фейк zapret
//! fake-tls-mod = ["rnd", "dupsid", "sni=www.google.com"]  # правки последней заготовки fake-tls
//! fake-quic = ["bin/quic_initial_www_google_com.bin"]
//! fake-http = ["…"]              # и ещё fake-unknown, fake-discord, fake-stun, fake-unknown-udp
//! fake-ttl = 0                   # 0 — как у запроса
//! split-pos = [1, "midsld"]      # числа и маркеры запроса: method, host, endhost, sld, midsld,
//!                                # endsld, sniext — со смещением, например sniext+1
//! seqovl = 681
//! seqovl-pattern = "bin/tls_clienthello_www_google_com.bin"   # или 0x… — байты прямо в значении
//! fakedsplit-pattern = "0x00"    # чем заполнять фейки fakedsplit; по умолчанию нули
//! hostfakesplit-host = "google.com"  # чужое имя хоста для hostfakesplit; без него — случайное
//! hostfakesplit-altorder = true  # хвост запроса уходит раньше настоящего имени
//! fake-syndata = "0x00"          # данные SYN для syndata; по умолчанию 16 нулей
//! fooling = ["ts"]               # и ещё badseq, md5sig
//! badseq-increment = 1000        # сдвиг номера последовательности фейка; по умолчанию −10000
//! badack-increment = -66000     # сдвиг подтверждения фейка; по умолчанию −66000
//! ip-id = "zero"                 # seq или zero
//! any-protocol = true
//! cutoff = "n4"                  # n — пакеты, d — пакеты с данными, s — относительный номер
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
    Capture, Cutoff, CutoffKind, DesyncConfig, MAX_FAKE_LEN, Marker, PortRange, SplitPos,
};
use crate::desync::IpIdMode;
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

/// Один профиль: отбор потоков и воздействие на них.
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
    pub desync: DesyncConfig,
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
            return list.contains(host) || (self.desync.autolist && autolist(host));
        }
        if self.desync.autolist {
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
}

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
        Ok(Self {
            name,
            profiles,
            lists_dir: lists.to_path_buf(),
            update,
            autolist_file: detector.1,
            detector: detector.0,
        })
    }

    /// Стратегия из параметров командной строки, без файла.
    ///
    /// TCP-профиль отбирает запросы по хостлисту, а при `tcp_by_address` —
    /// ещё и по адресу назначения; UDP-профиль (если `udp` задан) — датаграммы
    /// QUIC Initial по адресу. Воздействие у профилей общее.
    pub fn from_options(
        name: &str,
        hostlist: Option<HostList>,
        ipset: Option<IpSet>,
        tcp_ports: Vec<PortRange>,
        tcp_by_address: bool,
        udp_ports: Vec<PortRange>,
        desync: DesyncConfig,
    ) -> Self {
        let hostlist = hostlist.map(Arc::new);
        let ipset = ipset.map(Arc::new);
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
                    desync: desync.clone(),
                });
            }
            if tcp_by_address {
                profiles.push(Profile {
                    name: "tcp по адресу".to_owned(),
                    proto: Proto::Tcp,
                    l3: None,
                    ports: tcp_ports.clone(),
                    l7: Vec::new(),
                    hostlist: None,
                    hostlist_exclude: None,
                    ipset: ipset.clone(),
                    ipset_exclude: None,
                    desync: desync.clone(),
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
                desync,
            });
        }
        Self {
            name: name.to_owned(),
            profiles,
            lists_dir: PathBuf::from("."),
            update: Update::default(),
            autolist_file: None,
            detector: DetectorConfig::default(),
        }
    }

    /// Что перехватывать: объединение портов всех профилей и признаки, нужные
    /// детектору и счётчикам пакетов.
    pub fn capture(&self) -> Capture {
        let mut capture = Capture::default();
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
            if profile
                .desync
                .cutoff
                .is_some_and(|cutoff| cutoff.kind == CutoffKind::Packets)
            {
                capture.syn = true;
            }
            if profile.desync.autolist {
                capture.inbound = true;
            }
        }
        capture
    }
}

/// Краткое описание профиля для отчёта: порты, отбор, воздействие.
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

    let desync = &profile.desync;
    let mut action = Vec::new();
    if desync.fake {
        let files = [
            ("TLS", &desync.fake_tls),
            ("HTTP", &desync.fake_http),
            ("QUIC", &desync.fake_quic),
            ("Discord", &desync.fake_discord),
            ("STUN", &desync.fake_stun),
            ("неизвестный TCP", &desync.fake_unknown),
            ("неизвестный UDP", &desync.fake_unknown_udp),
        ];
        let mut sources: Vec<String> = files
            .iter()
            .filter(|(_, files)| !files.is_empty())
            .map(|(what, files)| format!("{what}: {} файл(ов)", files.len()))
            .collect();
        if !desync.fake_blobs.is_empty() {
            sources.push(format!("{} файл(ов)", desync.fake_blobs.len()));
        }
        if sources.is_empty() {
            sources.push("умолчания".to_owned());
        }
        action.push(format!(
            "фейки ({}) ×{}",
            sources.join(", "),
            desync.fake_repeats
        ));
        if let Some(ttl) = desync.fake_ttl {
            action.push(format!("TTL фейка {ttl}"));
        }
    }
    if desync.split {
        let mut positions: Vec<String> = desync
            .split_positions
            .iter()
            .map(ToString::to_string)
            .collect();
        positions.extend(desync.split_markers.iter().map(ToString::to_string));
        let overlap = if desync.split_overlap.is_empty() {
            String::new()
        } else {
            format!(", перекрытие {} байт", desync.split_overlap.len())
        };
        let named = desync.hfs_host.as_deref().map(|host| format!(" ({host})"));
        let flavor = match (desync.fakedsplit, desync.hostfakesplit, desync.disorder) {
            (true, _, _) => " с фейками из шаблона".to_owned(),
            (_, true, false) => format!(" с фейком имени хоста{}", named.unwrap_or_default()),
            (_, _, true) => " в обратном порядке".to_owned(),
            _ => String::new(),
        };
        action.push(format!("разрез {}{flavor}{overlap}", positions.join(",")));
    }
    if desync.syndata {
        action.push(format!("SYN с данными {} байт", desync.fake_syndata.len()));
    }
    if desync.fooling_ts {
        action.push("дурение по таймштампу".to_owned());
    }
    if desync.fooling_badseq {
        action.push(format!(
            "дурение по номеру: {:+} к последовательности, {:+} к подтверждению",
            desync.badseq_increment, desync.badack_increment
        ));
    }
    if desync.fooling_md5sig {
        action.push("дурение подписью MD5".to_owned());
    }
    if desync.ip_id == IpIdMode::Zero {
        action.push("ip_id zero".to_owned());
    }
    if desync.any_protocol {
        action.push("любой протокол".to_owned());
    }
    if let Some(cutoff) = desync.cutoff {
        action.push(format!("предел {cutoff}"));
    }
    if desync.autolist {
        action.push("автолист".to_owned());
    }
    let action = if action.is_empty() {
        "без воздействия".to_owned()
    } else {
        action.join(", ")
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
/// профилями — ипсет на tens of тысяч записей встречается в четырёх профилях.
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
    let ipset = cache.ipset(&paths(table, "ipset", lists)?).map_err(&at)?;
    let ipset_exclude = cache
        .ipset(&paths(table, "ipset-exclude", lists)?)
        .map_err(&at)?;
    let mut desync = desync(table.table("desync"), base).map_err(at)?;
    desync.autolist = flag(table, "autolist", "")?.unwrap_or(false);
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
        desync,
    })
}

fn desync(table: Option<&Table>, base: &Path) -> Result<DesyncConfig, String> {
    // Умолчания — как у zapret: один фейк с TTL запроса, без разреза.
    let mut desync = DesyncConfig {
        fake_ttl: None,
        ..DesyncConfig::default()
    };
    let Some(table) = table else {
        return Ok(desync);
    };
    let modes = string_list(table, "mode", "")?;
    for mode in &modes {
        if !matches!(
            mode.as_str(),
            "fake" | "multisplit" | "multidisorder" | "fakedsplit" | "hostfakesplit" | "syndata"
        ) {
            return Err(format!(
                "неизвестное воздействие «{mode}»: есть fake, multisplit, multidisorder, fakedsplit, hostfakesplit и syndata"
            ));
        }
    }
    if !modes.is_empty() {
        desync.fake = modes.iter().any(|mode| mode == "fake");
        desync.disorder = modes.iter().any(|mode| mode == "multidisorder");
        desync.fakedsplit = modes.iter().any(|mode| mode == "fakedsplit");
        desync.syndata = modes.iter().any(|mode| mode == "syndata");
        desync.hostfakesplit = modes.iter().any(|mode| mode == "hostfakesplit");
        desync.split = modes.iter().any(|mode| {
            matches!(
                mode.as_str(),
                "multisplit" | "multidisorder" | "fakedsplit" | "hostfakesplit"
            )
        });
    }
    desync.fake_repeats = count(table, "repeats")?.unwrap_or(1) as u8;
    desync.fake_ttl = count(table, "fake-ttl")?
        .filter(|&ttl| ttl != 0)
        .map(|ttl| ttl as u8);
    desync.fake_seq_offset = count(table, "fake-seq-offset")?.unwrap_or(0) as u32;
    desync.fake_len = count(table, "fake-len")?.unwrap_or(0);
    desync.fake_tls = blobs(table, "fake-tls", base)?;
    desync.fake_http = blobs(table, "fake-http", base)?;
    desync.fake_unknown = blobs(table, "fake-unknown", base)?;
    desync.fake_quic = blobs(table, "fake-quic", base)?;
    desync.fake_discord = blobs(table, "fake-discord", base)?;
    desync.fake_stun = blobs(table, "fake-stun", base)?;
    desync.fake_unknown_udp = blobs(table, "fake-unknown-udp", base)?;
    // Правки фейка TLS: `sni=` и `rndsni` применяются к последней заготовке
    // сразу, `rnd` и `dupsid` — к каждому запросу. Так в winws:
    // `--dpi-desync-fake-tls-mod` меняет последний заданный фейк.
    let mut sni = None;
    let mut random_sni = false;
    for item in string_list(table, "fake-tls-mod", "")? {
        let (name, value) = item
            .split_once('=')
            .map_or((item.as_str(), None), |(name, value)| {
                (name, Some(value.to_owned()))
            });
        match name {
            "none" => {}
            "rnd" => desync.tls_mod.rnd = true,
            "dupsid" => desync.tls_mod.dup_sid = true,
            "sni" => sni = Some(value),
            "rndsni" => random_sni = true,
            other => {
                return Err(format!(
                    "неизвестная правка фейка «{other}»: есть none, rnd, rndsni, dupsid и sni=имя"
                ));
            }
        }
    }
    if random_sni {
        let fake = desync
            .fake_tls
            .last_mut()
            .ok_or_else(|| "fake-tls-mod с rndsni, а fake-tls не задан".to_owned())?;
        crate::tlsfake::random_sni(fake, &mut crate::rng::Rng::from_entropy()).ok_or_else(
            || {
                "rndsni в fake-tls-mod: последняя заготовка fake-tls — не ClientHello с именем"
                    .to_owned()
            },
        )?;
    }
    if let Some(sni) = sni {
        let sni = sni
            .filter(|sni| !sni.is_empty() && sni.len() <= 63 && sni.is_ascii())
            .ok_or_else(|| "sni= в fake-tls-mod: имя хоста из 1..=63 знаков ASCII".to_owned())?;
        let fake = desync
            .fake_tls
            .last_mut()
            .ok_or_else(|| "sni= в fake-tls-mod, а fake-tls не задан".to_owned())?;
        crate::tlsfake::set_sni(fake, sni.as_bytes()).ok_or_else(|| {
            "sni= в fake-tls-mod: последняя заготовка fake-tls — не ClientHello с именем".to_owned()
        })?;
    }
    // Позиции разреза — числа и маркеры запроса в одном списке.
    for item in string_list(table, "split-pos", "")? {
        if let Some(pos) = SplitPos::parse(&item) {
            desync.split_markers.push(pos);
            continue;
        }
        let at = item.trim().parse::<usize>().map_err(|_| {
            format!(
                "не разобрать позицию разреза «{item}»: число или маркер ({}) со смещением, например midsld+1",
                Marker::names().collect::<Vec<_>>().join(", ")
            )
        })?;
        desync.split_positions.push(at);
    }
    // `fakedsplit` без позиций режет первый байт, `hostfakesplit` режет по имени
    // хоста — так в zapret; остальным разрезам без позиций достаётся второй байт.
    if desync.split
        && !desync.fakedsplit
        && !desync.hostfakesplit
        && desync.split_positions.is_empty()
        && desync.split_markers.is_empty()
    {
        desync.split_positions = vec![2];
    }
    let overlap = count(table, "seqovl")?.unwrap_or(0);
    let pattern = match string(table, "seqovl-pattern", "")? {
        Some(spec) => blob_spec(&spec, base, "шаблон перекрытия")?,
        None => Vec::new(),
    };
    desync.split_overlap = DesyncConfig::overlap_from(&pattern, overlap);
    desync.fakedsplit_pattern = match string(table, "fakedsplit-pattern", "")? {
        Some(spec) => blob_spec(&spec, base, "шаблон fakedsplit")?,
        None => Vec::new(),
    };
    if let Some(spec) = string(table, "fake-syndata", "")? {
        desync.fake_syndata = blob_spec(&spec, base, "данные SYN")?;
    }
    desync.hfs_host = string(table, "hostfakesplit-host", "")?;
    desync.hfs_altorder = flag(table, "hostfakesplit-altorder", "")?.unwrap_or(false);
    for fooling in string_list(table, "fooling", "")? {
        match fooling.as_str() {
            "ts" => desync.fooling_ts = true,
            "badseq" => desync.fooling_badseq = true,
            "md5sig" => desync.fooling_md5sig = true,
            other => {
                return Err(format!(
                    "неизвестное дурение «{other}»: есть ts, badseq и md5sig"
                ));
            }
        }
    }
    // Сдвиги badseq — как у zapret: −10000 к номеру последовательности, −66000 к подтверждению.
    desync.badseq_increment = signed(table, "badseq-increment")?.unwrap_or(desync.badseq_increment);
    desync.badack_increment = signed(table, "badack-increment")?.unwrap_or(desync.badack_increment);
    desync.ip_id = match string(table, "ip-id", "")?.as_deref() {
        None | Some("seq") => IpIdMode::Seq,
        Some("zero") => IpIdMode::Zero,
        Some(other) => return Err(format!("неизвестный режим ip_id «{other}»: seq или zero")),
    };
    desync.any_protocol = flag(table, "any-protocol", "")?.unwrap_or(false);
    desync.cutoff = match string(table, "cutoff", "")? {
        Some(text) => Some(
            Cutoff::parse(&text)
                .ok_or_else(|| format!("не разобрать предел «{text}»: например n4, d4 или s100"))?,
        ),
        None => None,
    };
    desync.validate()?;
    Ok(desync)
}

/// Таблица `[update]`: `base-url` — адрес папки репозитория, остальные записи —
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

/// Список заготовок: файл относительно `base` или байты `0x…`; для TLS и HTTP
/// ещё `!` — встроенный фейк zapret.
fn blobs(table: &Table, key: &str, base: &Path) -> Result<Vec<Vec<u8>>, String> {
    string_list(table, key, "")?
        .into_iter()
        .map(|spec| {
            let what = format!("фейк {key}");
            match spec.trim() {
                "!" if key == "fake-tls" => Ok(crate::tlsfake::BUILTIN.to_vec()),
                "!" if key == "fake-http" => Ok(crate::tlsfake::HTTP_BUILTIN.to_vec()),
                "!" => Err("«!» — встроенный фейк — есть только для TLS и HTTP".to_owned()),
                spec => blob_spec(spec, base, &what),
            }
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
