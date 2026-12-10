//! Утилита командной строки движка rabz.
//!
//! ```text
//! rabz run      [--strategy ФАЙЛ | --hostlist ФАЙЛ …] [настройки]   запустить движок
//! rabz filters  [--strategy ФАЙЛ | --hostlist ФАЙЛ …]               напечатать фильтры шардов
//! rabz lists    --hostlist ФАЙЛ [--ipset ФАЙЛ]                      проверить листы и замерить поиск
//! rabz test     [--strategy ФАЙЛ | --hostlist ФАЙЛ …] [--targets ФАЙЛ] таблица «цель × стратегия»
//! rabz update   [--strategy ФАЙЛ] [--check]                         обновить листы из репозитория запрета
//! rabz install  [--strategy ФАЙЛ]                                   зарегистрировать службу Windows
//! rabz remove                                                      удалить службу
//! rabz start | stop | status                                       управлять службой
//! rabz service  [--settings ФАЙЛ] [--log ФАЙЛ]                      работа в роли службы
//! ```
//!
//! Что именно запускать, движок берёт из трёх мест, от сильного к слабому:
//! ключи запуска, файл настроек `rabz.toml` (см. [`rabz::settings`]) и умолчания.

use std::ffi::OsString;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rabz::config::{
    Action, ActionKind, Config, IpIdMode, Limit, PortRange, Range, SplitPos, overlap_from,
};
use rabz::lists::{HostList, IpSet};
use rabz::settings::{Level, Settings};
use rabz::shard::ShardPlan;
use rabz::strategy::{self, Strategy};

const USAGE: &str = "\
rabz — движок обхода DPI

Использование:
  rabz run      [--strategy ФАЙЛ | --hostlist ФАЙЛ …]   запустить движок по стратегии или одному профилю
  rabz filters  [как run]                        напечатать фильтры шардов
  rabz lists    --hostlist ФАЙЛ [--ipset ФАЙЛ]   проверить листы и замерить поиск
  rabz test     [--strategy ФАЙЛ | как один профиль] [--targets ФАЙЛ]
                              таблица «цель × стратегия» — по адресу три пробы: HTTP/1.1,
                              TLS 1.2, TLS 1.3; стратегии по --strategy (можно повторять),
                              профиль из ключей либо стратегия из rabz.toml
  rabz update   [--strategy ФАЙЛ] [--check]      обновить листы из репозитория запрета
  rabz install  [--strategy ФАЙЛ]                зарегистрировать службу Windows
  rabz remove                                   удалить службу
  rabz start | stop | status                    управлять службой
  rabz service  [--settings ФАЙЛ] [--log ФАЙЛ]   работа в роли службы (запускает диспетчер)

Настройки (общие для консоли, тестера и службы; ключи сильнее файла):
  --settings FILE          файл настроек (по умолчанию rabz.toml рядом с rabz.exe или в рабочей папке)
  --strategy FILE          файл стратегии TOML: профили, цепочки воздействий, листы, автолист
  --lists DIR              папка листов (по умолчанию lists от base стратегии)
  --log-level error|info|debug
                           уровень журнала (по умолчанию info: запуск, автолист, итог; debug — ещё
                           строка состояния каждые 5 секунд)

Один профиль без файла (листы можно указывать несколько раз — записи объединяются;
ключи профиля сильнее стратегии из rabz.toml, а с явным --strategy их сочетать нельзя).
Ключи воздействия собирают цепочку — как [[profile.desync]] в файле стратегии:
  --hostlist FILE          хостлист в формате запрета
  --ipset FILE             ипсет в формате запрета
  --tcp-ports 80,443       порты назначения TCP (по умолчанию 443)
  --udp-ports 443          порты назначения UDP (по умолчанию 443; датаграммы отбираются по ипсету)
  --tcp-ipset              применять воздействие к TCP и по адресу назначения
  --mode LIST              воздействия через запятую в порядке цепочки — те же виды, что action
                           в файле стратегии; заменяют фейк по умолчанию:
                           fake, multisplit, multidisorder, fakedsplit, hostfakesplit, syndata
  --fake FILE|original     файл с содержимым фейка (можно несколько) либо копия запроса
  --repeats N              сколько раз отправить каждый фейк, 0..=16 (по умолчанию 1)
  --fake-ttl N             TTL фейка, 0 — как у запроса (по умолчанию 7)
  --fake-seq-offset N      сдвиг номера последовательности фейка (по умолчанию 0)
  --fake-len N             байт нагрузки во фейке-копии, 0 — весь (по умолчанию 0)
  --fooling ts|badseq|md5sig  как отбросить фейк на сервере (можно повторять):
                           ts — TSval сдвинут назад на 600000; badseq — номер последовательности
                           сдвинут на −10000, подтверждение на −66000; md5sig — TCP-опция MD5 signature
  --badseq-increment N     сдвиг номера последовательности фейка для badseq (по умолчанию −10000)
  --badack-increment N     сдвиг подтверждения фейка для badseq (по умолчанию −66000)
  --multidisorder          добавить разрез с частями в обратном порядке
  --fakedsplit             добавить разрез с фейками из шаблона вокруг частей
  --hostfakesplit          добавить разрез по имени хоста с фейком чужого имени
  --split-pos LIST         позиции разреза через запятую: числа (после N байт) либо маркеры запроса
                           со смещением (method, host, endhost, sld, midsld, endsld, sniext),
                           например 1,midsld-1; без позиций — после второго байта
  --fakedsplit-pattern F|0xHEX  шаблон фейков fakedsplit: файл или байты в значении (по умолчанию нули)
  --hostfakesplit-host H   чужое имя хоста для фейка; без него — случайное
  --syndata                SYN клиента уходит с приклеёнными данными
  --fake-syndata F|0xHEX   данные SYN: файл или байты в значении (по умолчанию 16 нулей)
  --seqovl N               перекрытие номера последовательности первой части разреза (по умолчанию 0)
  --seqovl-pattern FILE    шаблон перекрытия; без него — нули
  --ip-id seq|zero|rnd|none  идентификатор IPv4 у сгенерированных пакетов (по умолчанию seq)
  --any-protocol           воздействовать и на нераспознанный трафик (payload = all)
  --cutoff n4|d4|sN        предел: воздействовать, пока счётчик пакета не больше N (по умолчанию без предела)
  --autolist FILE          вести автолист в файле: хост с серией неудач попадает в хостлист

Движок:
  --shards N               число шардов (по умолчанию — по числу логических процессоров)
  --batch N                максимальный размер пачки, 1..=255 (по умолчанию 32)
  --queue-length N         длина очереди хендла, 32..=16384 (по умолчанию 16384)
  --queue-time N           время жизни пакета в очереди, мс, 100..=16000 (по умолчанию 2000)
  --queue-size N           объём очереди хендла, байт, 65535..=33554432 (по умолчанию максимум)
  --priority N             приоритет хендлов WinDivert, −30000..=30000 (по умолчанию 0)
  --lan                    перехватывать и трафик локальной сети (по умолчанию он не трогается)
  --duration N             секунд работы, затем штатная остановка; 0 — до Ctrl+C (по умолчанию 0)

Тестер:
  --targets FILE           список целей: Имя = \"https://…\" или Имя = \"PING:1.2.3.4\" (по умолчанию targets.txt)
  --attempts N             повторов каждой из трёх проб (по умолчанию 1)
  --timeout N              секунд на пробу (по умолчанию 10)
  --curl FILE              путь к curl.exe (по умолчанию системный)
  --no-baseline            без колонки «без движка»
  --profiles               добавить колонку на каждый профиль стратегии

Служба:
  --name NAME              имя службы (по умолчанию rabz)
  --log FILE               журнал службы (по умолчанию rabz.log рядом с файлом настроек, а без
                           него — рядом со стратегией)
";

/// Ключи воздействия командной строки — правки цепочки одного профиля.
#[derive(Default)]
struct Edits {
    /// Виды цепочки из `--mode`; `None` — цепочка ещё не задана, в ней один фейк.
    kinds: Option<Vec<ActionKind>>,
    /// Разрезы, добавленные отдельными ключами (`--multidisorder` и другими).
    extra_splits: Vec<ActionKind>,
    blobs: Vec<Vec<u8>>,
    repeats: Option<u8>,
    fake_ttl: Option<u8>,
    fake_seq_offset: i32,
    fake_len: usize,
    fooling_ts: Option<i32>,
    fooling_seq: Option<i32>,
    fooling_ack: Option<i32>,
    fooling_md5: bool,
    split_pos: Vec<SplitPos>,
    fakedsplit_pattern: Vec<u8>,
    host: Option<String>,
    syndata: bool,
    fake_syndata: Vec<u8>,
    ip_id: Option<IpIdMode>,
    any_protocol: bool,
    cutoff: Option<Limit>,
}

impl Edits {
    /// Задан ли хоть один ключ воздействия.
    fn touched(&self) -> bool {
        self.kinds.is_some()
            || !self.extra_splits.is_empty()
            || !self.blobs.is_empty()
            || self.repeats.is_some()
            || self.fake_ttl.is_some()
            || self.fake_seq_offset != 0
            || self.fake_len != 0
            || self.fooling_ts.is_some()
            || self.fooling_seq.is_some()
            || self.fooling_ack.is_some()
            || self.fooling_md5
            || !self.split_pos.is_empty()
            || !self.fakedsplit_pattern.is_empty()
            || self.host.is_some()
            || self.syndata
            || !self.fake_syndata.is_empty()
            || self.ip_id.is_some()
            || self.any_protocol
            || self.cutoff.is_some()
    }

    /// Собирает цепочку воздействий из правок.
    fn actions(&self) -> Result<Vec<Action>, String> {
        // Без `--mode` в цепочке один фейк; отдельные ключи разреза добавляются к нему.
        let mut kinds = self.kinds.clone().unwrap_or_else(|| vec![ActionKind::Fake]);
        let has_split = kinds.iter().any(|kind| kind.is_split());
        if !has_split {
            kinds.extend(self.extra_splits.iter().copied());
        }
        if self.syndata && !kinds.contains(&ActionKind::Syndata) {
            kinds.push(ActionKind::Syndata);
        }
        let mut actions = Vec::new();
        for kind in kinds {
            let mut action = Action::new(kind);
            let args = &mut action.args;
            match kind {
                ActionKind::Fake => {
                    args.blobs = self.blobs.clone();
                    // Умолчание командной строки — TTL 7, как у службы zapret 1.10.4;
                    // `--fake-ttl 0` — как у запроса.
                    args.fake_ttl = match self.fake_ttl {
                        None => Some(7),
                        Some(0) => None,
                        Some(ttl) => Some(ttl),
                    };
                    args.fake_len = self.fake_len;
                    if self.fake_seq_offset != 0 {
                        action.standard.tcp_seq =
                            Some(action.standard.tcp_seq.unwrap_or(0) + self.fake_seq_offset);
                    }
                }
                ActionKind::Multisplit | ActionKind::Multidisorder | ActionKind::Fakedsplit => {
                    // Умолчание позиции — как в zapret2: после второго байта.
                    args.positions = if self.split_pos.is_empty() {
                        vec![SplitPos::after(2)]
                    } else {
                        self.split_pos.clone()
                    };
                    if kind == ActionKind::Fakedsplit {
                        args.fakedsplit_pattern = self.fakedsplit_pattern.clone();
                    }
                }
                ActionKind::Hostfakesplit => args.host = self.host.clone(),
                ActionKind::Syndata if !self.fake_syndata.is_empty() => {
                    args.syndata = self.fake_syndata.clone();
                }
                _ => {}
            }
            // Дурение командной строки относится к фейкам — у всех видов, где они есть.
            if matches!(
                kind,
                ActionKind::Fake
                    | ActionKind::Fakedsplit
                    | ActionKind::Hostfakesplit
                    | ActionKind::Send
            ) {
                if self.fooling_ts.is_some() {
                    action.standard.tcp_ts = self.fooling_ts;
                }
                if self.fooling_seq.is_some() {
                    action.standard.tcp_seq = self.fooling_seq;
                }
                if self.fooling_ack.is_some() {
                    action.standard.tcp_ack = self.fooling_ack;
                }
                action.standard.tcp_md5 |= self.fooling_md5;
            }
            // Повторы не множат части простого разреза.
            if !matches!(kind, ActionKind::Multisplit | ActionKind::Multidisorder) {
                action.standard.repeats = self.repeats.unwrap_or(action.standard.repeats);
            }
            if let Some(ip_id) = self.ip_id {
                action.standard.ip_id = ip_id;
            }
            if self.any_protocol {
                action.standard.payload = rabz::config::PayloadFilter::ALL;
            }
            if let Some(limit) = self.cutoff {
                action.standard.out_range = Range::Before(limit);
            }
            action.validate()?;
            actions.push(action);
        }
        Ok(actions)
    }
}

/// Настройки, взятые из аргументов командной строки.
struct Options {
    settings: Option<PathBuf>,
    lists: Option<PathBuf>,
    log_level: Option<Level>,
    check: bool,
    strategy: Option<PathBuf>,
    hostlists: Vec<PathBuf>,
    ipsets: Vec<PathBuf>,
    tcp_ports: Vec<PortRange>,
    udp_ports: Vec<PortRange>,
    tcp_ipset: bool,
    edits: Edits,
    seqovl: usize,
    seqovl_pattern: Option<Vec<u8>>,
    autolist: Option<PathBuf>,
    cfg: Config,
    duration_secs: u64,
    log: Option<PathBuf>,
    service_name: String,
    targets: PathBuf,
    attempts: usize,
    timeout: u64,
    curl: PathBuf,
    baseline: bool,
    profiles: bool,
}

impl Options {
    /// Есть ли параметры профиля без файла стратегии.
    fn single_profile(&self) -> bool {
        !(self.hostlists.is_empty()
            && self.ipsets.is_empty()
            && !self.edits.touched()
            && self.seqovl_pattern.is_none())
    }

    /// Цепочка воздействий одного профиля с перекрытием разреза.
    fn actions(&self) -> Result<Vec<Action>, String> {
        let mut actions = self.edits.actions()?;
        if self.seqovl > 0 {
            let pattern = self.seqovl_pattern.as_deref().unwrap_or(&[]);
            let overlap = overlap_from(pattern, self.seqovl);
            let with_overlap: Vec<ActionKind> = actions
                .iter()
                .filter(|action| {
                    matches!(action.kind, ActionKind::Multisplit | ActionKind::Fakedsplit)
                })
                .map(|action| action.kind)
                .collect();
            if with_overlap.is_empty() {
                return Err(
                    "--seqovl относится к разрезу: добавьте multisplit или fakedsplit (--mode, --split-pos, --fakedsplit)"
                        .to_owned(),
                );
            }
            for action in &mut actions {
                if matches!(action.kind, ActionKind::Multisplit | ActionKind::Fakedsplit) {
                    action.args.overlap = overlap.clone();
                    action.validate()?;
                }
            }
        }
        Ok(actions)
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("run") => cmd_run(&args[1..]),
        Some("filters") => cmd_filters(&args[1..]),
        Some("lists") => cmd_lists(&args[1..]),
        Some("test") => cmd_test(&args[1..]),
        Some("update") => cmd_update(&args[1..]),
        Some("install") => cmd_install(&args[1..]),
        Some("remove") => cmd_remove(&args[1..]),
        Some("start") => cmd_service_control(&args[1..], "start"),
        Some("stop") => cmd_service_control(&args[1..], "stop"),
        Some("status") => cmd_service_control(&args[1..], "status"),
        Some("service") => cmd_service(&args[1..]),
        None | Some("help") | Some("--help") | Some("-h") => {
            print!("{USAGE}");
            0
        }
        Some(other) => fail(&format!("неизвестная команда «{other}»\n\n{USAGE}")),
    };
    ExitCode::from(code)
}

/// Печатает ошибку и возвращает код возврата 1.
fn fail(message: &str) -> u8 {
    eprintln!("Ошибка: {message}");
    1
}

fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut opts = Options {
        settings: None,
        lists: None,
        log_level: None,
        check: false,
        strategy: None,
        hostlists: Vec::new(),
        ipsets: Vec::new(),
        tcp_ports: vec![PortRange::single(443)],
        udp_ports: vec![PortRange::single(443)],
        tcp_ipset: false,
        edits: Edits::default(),
        seqovl: 0,
        seqovl_pattern: None,
        autolist: None,
        cfg: Config::default(),
        duration_secs: 0,
        log: None,
        service_name: rabz::service::DEFAULT_NAME.to_owned(),
        targets: PathBuf::from("targets.txt"),
        attempts: 1,
        timeout: 10,
        curl: PathBuf::from("curl.exe"),
        baseline: true,
        profiles: false,
    };
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let cfg = &mut opts.cfg;
        let d = &mut opts.edits;
        match flag {
            "--settings" => opts.settings = Some(PathBuf::from(value(args, &mut i, flag)?)),
            "--lists" => opts.lists = Some(PathBuf::from(value(args, &mut i, flag)?)),
            "--log-level" => {
                let what = value(args, &mut i, flag)?;
                opts.log_level = Some(Level::parse(what).ok_or_else(|| {
                    format!("неизвестный уровень журнала «{what}»: error, info или debug")
                })?);
            }
            "--check" => opts.check = true,
            "--strategy" => opts.strategy = Some(PathBuf::from(value(args, &mut i, flag)?)),
            "--hostlist" => opts
                .hostlists
                .push(PathBuf::from(value(args, &mut i, flag)?)),
            "--ipset" => opts.ipsets.push(PathBuf::from(value(args, &mut i, flag)?)),
            "--tcp-ports" => opts.tcp_ports = ports(args, &mut i, flag)?,
            "--udp-ports" => opts.udp_ports = ports(args, &mut i, flag)?,
            "--tcp-ipset" => opts.tcp_ipset = true,
            "--fake" => {
                let what = value(args, &mut i, flag)?;
                if what != "original" {
                    let bytes = std::fs::read(what)
                        .map_err(|error| format!("не удалось прочитать фейк {what}: {error}"))?;
                    d.blobs.push(bytes);
                }
            }
            "--repeats" => {
                let repeats: usize = number(args, &mut i, flag)?;
                d.repeats = Some(u8::try_from(repeats).map_err(|_| {
                    format!("после «{flag}» нужно число не больше 255, а идёт «{repeats}»")
                })?);
            }
            // Ноль — TTL как у запроса.
            "--fake-ttl" => {
                let ttl: u8 = number(args, &mut i, flag)?;
                d.fake_ttl = Some(ttl);
            }
            "--fake-seq-offset" => d.fake_seq_offset = number(args, &mut i, flag)?,
            "--fake-len" => d.fake_len = number(args, &mut i, flag)?,
            "--fooling" => {
                let what = value(args, &mut i, flag)?;
                match what {
                    "ts" => d.fooling_ts = Some(d.fooling_ts.unwrap_or(-600_000)),
                    "badseq" => {
                        d.fooling_seq = Some(d.fooling_seq.unwrap_or(-10_000));
                        d.fooling_ack = Some(d.fooling_ack.unwrap_or(-66_000));
                    }
                    "md5sig" => d.fooling_md5 = true,
                    _ => {
                        return Err(format!(
                            "неизвестное дурение «{what}»: есть ts, badseq и md5sig"
                        ));
                    }
                }
            }
            "--badseq-increment" => d.fooling_seq = Some(number(args, &mut i, flag)?),
            "--badack-increment" => d.fooling_ack = Some(number(args, &mut i, flag)?),
            "--split-pos" => {
                let text = value(args, &mut i, flag)?;
                for part in text.split(',') {
                    let part = part.trim();
                    let pos = SplitPos::parse(part).ok_or_else(|| {
                        format!(
                            "после «{flag}» должна быть позиция — число или маркер, а идёт «{part}»"
                        )
                    })?;
                    d.split_pos.push(pos);
                }
            }
            "--mode" => {
                // Тот же список, что action в файле стратегии: заменяет фейк по умолчанию.
                let what = value(args, &mut i, flag)?;
                let mut kinds = Vec::new();
                for mode in what.split(',') {
                    let kind = ActionKind::parse(mode.trim()).ok_or_else(|| {
                        format!(
                            "неизвестное воздействие «{}»: есть {}",
                            mode.trim(),
                            ActionKind::names().collect::<Vec<_>>().join(", ")
                        )
                    })?;
                    kinds.push(kind);
                }
                d.kinds = Some(kinds);
            }
            "--multidisorder" => d.extra_splits.push(ActionKind::Multidisorder),
            "--fakedsplit" => d.extra_splits.push(ActionKind::Fakedsplit),
            "--fakedsplit-pattern" => {
                let spec = value(args, &mut i, flag)?;
                d.fakedsplit_pattern = blob_arg(spec, "шаблон fakedsplit")?;
            }
            "--hostfakesplit" => d.extra_splits.push(ActionKind::Hostfakesplit),
            "--hostfakesplit-host" => {
                d.host = Some(value(args, &mut i, flag)?.to_owned());
            }
            "--syndata" => d.syndata = true,
            "--fake-syndata" => {
                let spec = value(args, &mut i, flag)?;
                d.fake_syndata = blob_arg(spec, "данные SYN")?;
            }
            "--seqovl" => opts.seqovl = number(args, &mut i, flag)?,
            "--seqovl-pattern" => {
                let file = value(args, &mut i, flag)?;
                let pattern = std::fs::read(file)
                    .map_err(|error| format!("не удалось прочитать шаблон {file}: {error}"))?;
                opts.seqovl_pattern = Some(pattern);
            }
            "--ip-id" => {
                let what = value(args, &mut i, flag)?;
                d.ip_id = Some(IpIdMode::parse(what).ok_or_else(|| {
                    format!("неизвестный режим ip_id «{what}»: seq, zero, rnd или none")
                })?);
            }
            "--any-protocol" => d.any_protocol = true,
            "--cutoff" => {
                let what = value(args, &mut i, flag)?;
                d.cutoff = Some(Limit::parse(what).ok_or_else(|| {
                    format!("не разобрать предел «{what}»: например n4, d4 или s100")
                })?);
            }
            "--autolist" => opts.autolist = Some(PathBuf::from(value(args, &mut i, flag)?)),
            "--shards" => cfg.shards = Some(number(args, &mut i, flag)?),
            "--batch" => cfg.batch = number(args, &mut i, flag)?,
            "--queue-length" => cfg.queue.length = number(args, &mut i, flag)?,
            "--queue-time" => cfg.queue.time_ms = number(args, &mut i, flag)?,
            "--queue-size" => cfg.queue.size_bytes = number(args, &mut i, flag)?,
            "--priority" => cfg.priority = number(args, &mut i, flag)?,
            "--lan" => cfg.lan = true,
            "--duration" => opts.duration_secs = number(args, &mut i, flag)?,
            "--log" => opts.log = Some(PathBuf::from(value(args, &mut i, flag)?)),
            "--name" => opts.service_name = value(args, &mut i, flag)?.to_owned(),
            "--targets" => opts.targets = PathBuf::from(value(args, &mut i, flag)?),
            "--attempts" => opts.attempts = number(args, &mut i, flag)?,
            "--timeout" => opts.timeout = number(args, &mut i, flag)?,
            "--curl" => opts.curl = PathBuf::from(value(args, &mut i, flag)?),
            "--no-baseline" => opts.baseline = false,
            "--profiles" => opts.profiles = true,
            other => return Err(format!("неизвестный параметр «{other}»")),
        }
        i += 1;
    }
    Ok(opts)
}

/// Значение параметра — следующий аргумент.
fn value<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| format!("у параметра «{flag}» нет значения"))
}

/// Заготовка из параметра командной строки: `0x…` — байты прямо в значении,
/// иначе файл.
fn blob_arg(spec: &str, what: &str) -> Result<Vec<u8>, String> {
    let Some(hex) = spec.strip_prefix("0x") else {
        return std::fs::read(spec)
            .map_err(|error| format!("не удалось прочитать {what} {spec}: {error}"));
    };
    if hex.is_empty() || hex.len() % 2 != 0 || !hex.is_ascii() {
        return Err(format!("не разобрать {what} «{spec}»"));
    }
    hex.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap_or(""), 16))
        .collect::<Result<Vec<u8>, _>>()
        .map_err(|_| format!("не разобрать {what} «{spec}»"))
}

fn number<T: std::str::FromStr>(args: &[String], i: &mut usize, flag: &str) -> Result<T, String> {
    let text = value(args, i, flag)?;
    text.parse()
        .map_err(|_| format!("после «{flag}» должно быть число, а идёт «{text}»"))
}

fn ports(args: &[String], i: &mut usize, flag: &str) -> Result<Vec<PortRange>, String> {
    let text = value(args, i, flag)?;
    let mut ports = Vec::new();
    for part in text.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let range = PortRange::parse(part).ok_or_else(|| {
            format!("после «{flag}» должен быть порт или диапазон, а идёт «{part}»")
        })?;
        if !ports.contains(&range) {
            ports.push(range);
        }
    }
    Ok(ports)
}

/// Что взято из файла настроек и что поверх него ключами запуска.
struct Setup {
    settings: Settings,
    /// Стратегия: ключ сильнее файла.
    strategy: Option<PathBuf>,
    /// Папка листов движка; `None` — `lists` от `base` стратегии.
    lists: Option<PathBuf>,
    level: Level,
    /// Стратегия из файла настроек, которую заменяют параметры профиля в ключах.
    replaced: Option<PathBuf>,
}

/// Читает файл настроек и накладывает на него ключи запуска.
fn setup(opts: &Options) -> Result<Setup, String> {
    let settings = Settings::find(opts.settings.as_deref())?;
    // Параметры профиля в командной строке — тоже ключи, и они сильнее файла:
    // стратегия из rabz.toml тогда не берётся.
    let replaced = match (&opts.strategy, &settings.strategy) {
        (None, Some(from_file)) if opts.single_profile() => Some(from_file.clone()),
        _ => None,
    };
    Ok(Setup {
        strategy: opts.strategy.clone().or_else(|| settings.strategy.clone()),
        lists: opts.lists.clone().or_else(|| settings.lists.clone()),
        level: opts.log_level.unwrap_or(settings.level),
        settings,
        replaced,
    })
}

/// Стратегия из файла или из параметров одного профиля.
fn load_strategy(opts: &Options) -> Result<(Strategy, Config, Setup), String> {
    let setup = setup(opts)?;
    if let Some(path) = setup.strategy.clone().filter(|_| setup.replaced.is_none()) {
        if opts.single_profile() {
            return Err(
                "--strategy нельзя смешивать с параметрами профиля: задайте профили в файле"
                    .to_owned(),
            );
        }
        let strategy = Strategy::load(&path, setup.lists.as_deref())?;
        let cfg = Config {
            capture: strategy.capture(),
            ..opts.cfg.clone()
        };
        cfg.validate()?;
        return Ok((strategy, cfg, setup));
    }
    if opts.hostlists.is_empty() && opts.ipsets.is_empty() {
        return Err(
            "не задан ни файл стратегии (--strategy, или strategy в rabz.toml), ни листы (--hostlist, --ipset)"
                .to_owned(),
        );
    }
    let text = strategy::read_files(&opts.hostlists, "хостлист")?;
    let hostlist = (!opts.hostlists.is_empty()).then(|| HostList::from_text(&text));
    let text = strategy::read_files(&opts.ipsets, "ипсет")?;
    let ipset = (!opts.ipsets.is_empty()).then(|| IpSet::from_text(&text));
    let actions = opts.actions()?;
    let tcp_ports = opts.tcp_ports.clone();
    let udp_ports = if ipset.is_some() {
        opts.udp_ports.clone()
    } else {
        Vec::new()
    };
    let mut strategy = Strategy::from_options(
        "командная строка",
        hostlist,
        ipset,
        tcp_ports,
        opts.tcp_ipset,
        udp_ports,
        actions,
    )
    .with_list_files(opts.hostlists.clone(), opts.ipsets.clone());
    // Автолист ведёт профиль по хостлисту: ему подходят любые потоки на его портах.
    if let Some(path) = &opts.autolist {
        if let Some(profile) = strategy
            .profiles
            .iter_mut()
            .find(|profile| profile.hostlist.is_some())
        {
            profile.autolist = true;
            strategy.autolist_file = Some(path.clone());
        } else {
            return Err(
                "--autolist требует --hostlist: автолист ведёт профиль с хостлистом".to_owned(),
            );
        }
    }
    let cfg = Config {
        capture: strategy.capture(),
        ..opts.cfg.clone()
    };
    cfg.validate()?;
    Ok((strategy, cfg, setup))
}

/// Печатает листы: число записей, пропущенные строки, время поиска.
fn cmd_lists(args: &[String]) -> u8 {
    let opts = match parse_options(args) {
        Ok(opts) => opts,
        Err(message) => return fail(&message),
    };
    if opts.hostlists.is_empty() && opts.ipsets.is_empty() {
        return fail("не заданы листы: --hostlist ФАЙЛ [--ipset ФАЙЛ]");
    }
    let started = Instant::now();
    let host_text = match strategy::read_files(&opts.hostlists, "хостлист") {
        Ok(text) => text,
        Err(message) => return fail(&message),
    };
    let ip_text = match strategy::read_files(&opts.ipsets, "ипсет") {
        Ok(text) => text,
        Err(message) => return fail(&message),
    };
    let hostlist = HostList::from_text(&host_text);
    let ipset = IpSet::from_text(&ip_text);
    println!(
        "Листы прочитаны за {} мс: хостлист — {} записей, ипсет — {} записей",
        started.elapsed().as_millis(),
        hostlist.len(),
        ipset.len()
    );
    if hostlist.skipped > 0 {
        println!(
            "  хостлист: пропущено {} строк, которые не удалось разобрать",
            hostlist.skipped
        );
    }
    if ipset.skipped > 0 {
        println!(
            "  ипсет: пропущено {} строк, которые не удалось разобрать",
            ipset.skipped
        );
    }

    // Первые записи хостлиста — это гарантированные попадания; имя с приставкой — промах.
    let hits: Vec<Vec<u8>> = host_text
        .lines()
        .map(|line| line.trim_start())
        .filter(|line| !line.is_empty() && !line.starts_with(['#', ';', '/']))
        .filter_map(|line| line.split('#').next().map(str::trim))
        .map(|line| {
            line.split_whitespace()
                .next_back()
                .unwrap_or("")
                .trim_start_matches(['^', '*'])
                .trim_start_matches('.')
                .trim_end_matches('.')
        })
        .filter(|name| !name.is_empty())
        .map(|name| name.to_ascii_lowercase().into_bytes())
        .take(2000)
        .collect();
    if !hits.is_empty() {
        let (mut found, mut missing) = (0usize, Vec::new());
        for hit in &hits {
            if hostlist.contains_ignore_ascii_case(hit) {
                found += 1;
            } else {
                missing.push(String::from_utf8_lossy(hit).into_owned());
            }
        }
        let mut k = 0;
        let hit = ns_per_op(
            || {
                let found = hostlist.contains_ignore_ascii_case(black_box(&hits[k]));
                k = (k + 1) % hits.len();
                found
            },
            200_000,
        );
        let misses: Vec<Vec<u8>> = hits
            .iter()
            .map(|name| [b"absent-".as_slice(), name].concat())
            .collect();
        let mut k = 0;
        let miss = ns_per_op(
            || {
                let found = hostlist.contains_ignore_ascii_case(black_box(&misses[k]));
                k = (k + 1) % misses.len();
                found
            },
            200_000,
        );
        println!(
            "Хостлист, {} записей: попадание {hit:.0} нс, промах {miss:.0} нс; проб на попадание {} (не найдено {})",
            hostlist.len(),
            hits.len(),
            hits.len() - found
        );
        if !missing.is_empty() {
            println!("  не найдены, хотя взяты из списка: {}", missing.join(", "));
        }
    }
    let addresses: Vec<std::net::IpAddr> = ip_text
        .lines()
        .filter_map(|line| line.split('#').next().map(str::trim))
        .filter(|line| !line.is_empty())
        .filter_map(|line| line.split_whitespace().next())
        .filter_map(|token| token.split('/').next().and_then(|addr| addr.parse().ok()))
        .take(2000)
        .collect();
    if !addresses.is_empty() {
        let mut k = 0;
        let hit = ns_per_op(
            || {
                let found = ipset.contains(black_box(addresses[k]));
                k = (k + 1) % addresses.len();
                found
            },
            200_000,
        );
        println!("Ипсет, {} записей: попадание {hit:.0} нс", ipset.len());
    }
    0
}

/// Время одной операции в наносекундах.
fn ns_per_op<T>(mut run: impl FnMut() -> T, iterations: u32) -> f64 {
    let started = Instant::now();
    for _ in 0..iterations {
        black_box(run());
    }
    started.elapsed().as_nanos() as f64 / f64::from(iterations)
}

fn cmd_filters(args: &[String]) -> u8 {
    let opts = match parse_options(args) {
        Ok(opts) => opts,
        Err(message) => return fail(&message),
    };
    let (_, cfg, _) = match load_strategy(&opts) {
        Ok(loaded) => loaded,
        Err(message) => return fail(&message),
    };
    let plan = ShardPlan::for_config(&cfg);
    println!("Шардов (воркеров): {}", plan.count());
    print!("{plan}");
    0
}

fn cmd_run(args: &[String]) -> u8 {
    let opts = match parse_options(args) {
        Ok(opts) => opts,
        Err(message) => return fail(&message),
    };
    let (strategy, cfg, setup) = match load_strategy(&opts) {
        Ok(loaded) => loaded,
        Err(message) => return fail(&message),
    };
    let strategy = Arc::new(strategy);
    let autolist = match rabz::app::load_autolist(&strategy) {
        Ok(autolist) => autolist,
        Err(message) => return fail(&message),
    };
    let ctrl_c = rabz::console::CtrlCGuard::install();
    let output = rabz::app::Output::console().with_level(setup.level);
    if !ctrl_c.is_installed() {
        output.line("Ctrl+C не перехватывается: остановка — закрытием окна.");
    }
    if let Some(path) = &setup.replaced {
        output.line(format!(
            "Профиль задан ключами: стратегия {} из файла настроек не используется.",
            path.display()
        ));
    }
    let duration = (opts.duration_secs > 0).then(|| Duration::from_secs(opts.duration_secs));
    let stop = Arc::new(rabz::console::stop_requested);
    match rabz::app::drive(strategy, cfg, autolist, output, duration, stop) {
        Ok(_) => 0,
        Err(message) => fail(&message),
    }
}

fn cmd_test(args: &[String]) -> u8 {
    let opts = match parse_options(args) {
        Ok(opts) => opts,
        Err(message) => return fail(&message),
    };
    // Несколько стратегий: --strategy в команде test можно повторять.
    let mut paths = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--strategy" {
            i += 1;
            match args.get(i) {
                Some(path) => paths.push(PathBuf::from(path)),
                None => return fail("у параметра «--strategy» нет значения"),
            }
        }
        i += 1;
    }
    let setup = match setup(&opts) {
        Ok(setup) => setup,
        Err(message) => return fail(&message),
    };
    let strategies = match strategies_to_test(&opts, &paths, &setup) {
        Ok(strategies) => strategies,
        Err(message) => return fail(&message),
    };
    if opts.attempts == 0 {
        return fail("--attempts должен быть больше нуля");
    }
    // Список целей по умолчанию — в рабочей папке, а если его там нет — рядом с настройками.
    let targets_file = match &setup.settings.file {
        Some(file) if !opts.targets.exists() => file
            .parent()
            .map(|dir| dir.join(&opts.targets))
            .unwrap_or_else(|| opts.targets.clone()),
        _ => opts.targets.clone(),
    };
    let targets = match std::fs::read_to_string(&targets_file) {
        Ok(text) => text,
        Err(error) => {
            return fail(&format!(
                "не удалось прочитать список целей {}: {error}",
                targets_file.display()
            ));
        }
    };
    let targets = match rabz::tester::read_targets(&targets) {
        Ok(targets) => targets,
        Err(message) => return fail(&message),
    };
    let settings = rabz::tester::Settings {
        strategies,
        cfg: opts.cfg.clone(),
        attempts: opts.attempts,
        timeout: opts.timeout,
        curl: opts.curl.clone(),
        baseline: opts.baseline,
        profiles: opts.profiles,
    };
    let output = rabz::app::Output::console().with_level(setup.level);
    match rabz::tester::run(settings, targets, &output) {
        Ok(()) => 0,
        Err(message) => fail(&message),
    }
}

/// Что проверять тестеру: стратегии из `--strategy`; без них — профиль из
/// параметров командной строки, как у `run`; без них — стратегию из настроек.
fn strategies_to_test(
    opts: &Options,
    paths: &[PathBuf],
    setup: &Setup,
) -> Result<Vec<Strategy>, String> {
    if !paths.is_empty() {
        if opts.single_profile() {
            return Err(
                "--strategy нельзя смешивать с параметрами профиля: задайте профили в файле"
                    .to_owned(),
            );
        }
        return paths
            .iter()
            .map(|path| Strategy::load(path, setup.lists.as_deref()))
            .collect();
    }
    if opts.single_profile() {
        let (strategy, _, _) = load_strategy(opts)?;
        return Ok(vec![strategy]);
    }
    setup
        .strategy
        .iter()
        .map(|path| Strategy::load(path, setup.lists.as_deref()))
        .collect()
}

/// Обновляет листы стратегии из репозитория запрета.
fn cmd_update(args: &[String]) -> u8 {
    let opts = match parse_options(args) {
        Ok(opts) => opts,
        Err(message) => return fail(&message),
    };
    let (strategy, _, setup) = match load_strategy(&opts) {
        Ok(loaded) => loaded,
        Err(message) => return fail(&message),
    };
    let output = rabz::app::Output::console().with_level(setup.level);
    match rabz::update::run(
        &strategy,
        &strategy.lists_dir,
        opts.check,
        &opts.service_name,
        &output,
    ) {
        Ok(true) => 0,
        Ok(false) => 1,
        Err(message) => fail(&message),
    }
}

/// Путь без префикса `\\?\`, который добавляет `canonicalize`: так он читаем
/// в сообщениях и в командной строке службы, а означает то же самое.
fn plain(path: PathBuf) -> PathBuf {
    let text = path.to_string_lossy().into_owned();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    match text.strip_prefix(r"\\?\") {
        Some(rest) => PathBuf::from(rest),
        None => path,
    }
}

/// Абсолютный путь к файлу: так он верен из любой рабочей папки службы.
fn absolute(path: &Path) -> Result<PathBuf, String> {
    let full = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| format!("не определить рабочую папку: {error}"))?
            .join(path)
    };
    full.canonicalize()
        .map(plain)
        .map_err(|error| format!("не найден {}: {error}", full.display()))
}

/// Абсолютный путь к файлу, которого может ещё не быть (журнал службы):
/// проверяется и раскрывается его папка, имя присоединяется как есть.
fn absolute_or_new(path: &Path) -> Result<PathBuf, String> {
    let full = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| format!("не определить рабочую папку: {error}"))?
            .join(path)
    };
    let name = full
        .file_name()
        .ok_or_else(|| format!("в пути нет имени файла: {}", full.display()))?;
    let parent = full.parent().unwrap_or(Path::new("."));
    let parent = parent
        .canonicalize()
        .map(plain)
        .map_err(|error| format!("не найден {}: {error}", parent.display()))?;
    Ok(parent.join(name))
}

/// Папка журнала службы по умолчанию: рядом с файлом настроек, а без него —
/// рядом со стратегией.
fn home_dir(setup: &Setup, strategy: &Path) -> PathBuf {
    setup
        .settings
        .file
        .as_deref()
        .or(Some(strategy))
        .and_then(Path::parent)
        .unwrap_or(Path::new("."))
        .to_path_buf()
}

fn cmd_install(args: &[String]) -> u8 {
    let opts = match parse_options(args) {
        Ok(opts) => opts,
        Err(message) => return fail(&message),
    };
    // Стратегию проверяем сейчас, а не при первом запуске службы.
    let (_, _, setup) = match load_strategy(&opts) {
        Ok(loaded) => loaded,
        Err(message) => return fail(&message),
    };
    // Профиль ключами службу не запускает: службе передаются только файлы.
    if setup.replaced.is_some() {
        return fail(
            "для службы нужна стратегия из файла (--strategy ФАЙЛ или strategy в rabz.toml): профиль ключами службе не передать",
        );
    }
    let Some(from_settings) = &setup.strategy else {
        return fail("для службы нужна стратегия: --strategy ФАЙЛ или strategy в rabz.toml");
    };
    let strategy = match absolute(from_settings) {
        Ok(path) => path,
        Err(message) => return fail(&message),
    };
    let log = match &opts.log {
        Some(log) => absolute_or_new(Path::new(log)),
        None => Ok(home_dir(&setup, &strategy).join("rabz.log")),
    };
    let log = match log {
        Ok(log) => log,
        Err(message) => return fail(&message),
    };
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(error) => return fail(&format!("не определить путь к rabz.exe: {error}")),
    };
    // Аргументы уходят службе по одному: крейт сам расставит кавычки в командной строке.
    let mut arguments = vec![OsString::from("service")];
    // С файлом настроек служба читает стратегию, папку листов и уровень журнала
    // сама — их правка не требует переустановки службы.
    if let Some(file) = &setup.settings.file {
        arguments.push(OsString::from("--settings"));
        arguments.push(file.as_os_str().to_owned());
    }
    // Стратегия, заданная ключом, сильнее файла: службе она передаётся явно.
    if opts.strategy.is_some() || setup.settings.file.is_none() {
        arguments.push(OsString::from("--strategy"));
        arguments.push(strategy.as_os_str().to_owned());
    }
    arguments.push(OsString::from("--log"));
    arguments.push(log.as_os_str().to_owned());
    match rabz::service::install(&opts.service_name, &exe, &arguments) {
        Ok(()) => {}
        Err(error) => return fail(&error.to_string()),
    }
    println!(
        "Служба «{}» зарегистрирована: запуск вместе с системой, журнал {}.",
        opts.service_name,
        log.display()
    );
    println!("Стратегия: {}", strategy.display());
    if let Some(file) = &setup.settings.file {
        println!("Настройки: {}", file.display());
    }
    println!("Управление: rabz start | stop | status, удалить: rabz remove");
    0
}

fn cmd_remove(args: &[String]) -> u8 {
    let opts = match parse_options(args) {
        Ok(opts) => opts,
        Err(message) => return fail(&message),
    };
    match rabz::service::remove(&opts.service_name) {
        Ok(()) => {
            println!(
                "Служба «{}» остановлена и помечена на удаление.",
                opts.service_name
            );
            0
        }
        Err(error) => fail(&error.to_string()),
    }
}

fn cmd_service_control(args: &[String], action: &str) -> u8 {
    let opts = match parse_options(args) {
        Ok(opts) => opts,
        Err(message) => return fail(&message),
    };
    let name = &opts.service_name;
    let result = match action {
        "start" => rabz::service::start(name).map(|()| "запущена".to_owned()),
        "stop" => rabz::service::stop(name).map(|()| "остановлена".to_owned()),
        _ => rabz::service::state(name).map(|state| format!("{state:?}")),
    };
    match result {
        Ok(text) => {
            println!("Служба «{name}»: {text}");
            0
        }
        Err(error) => fail(&error.to_string()),
    }
}

/// Работа в роли службы: диспетчер служб вызывает этот поток, отчёт — в журнал.
///
/// Настройки служба ищет там же, где консоль: `--settings`, затем `rabz.toml`
/// рядом с `rabz.exe` — рабочая папка службы системная, на неё опираться нельзя.
fn cmd_service(args: &[String]) -> u8 {
    let opts = match parse_options(args) {
        Ok(opts) => opts,
        Err(message) => return fail(&message),
    };
    let (strategy, cfg, setup) = match load_strategy(&opts) {
        Ok(loaded) => loaded,
        Err(message) => return fail(&message),
    };
    let strategy = Arc::new(strategy);
    let autolist = match rabz::app::load_autolist(&strategy) {
        Ok(autolist) => autolist,
        Err(message) => return fail(&message),
    };
    let log = opts.log.clone().unwrap_or_else(|| {
        home_dir(&setup, setup.strategy.as_deref().unwrap_or(Path::new("."))).join("rabz.log")
    });
    let output = match rabz::app::Output::file(&log) {
        Ok(output) => output.with_level(setup.level),
        Err(error) => return fail(&format!("не открыть журнал {}: {error}", log.display())),
    };
    output.line(format!(
        "--- служба запущена {} ---",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs())
    ));
    let stop = Arc::new(rabz::service::stop_requested);
    let result = rabz::service::run(move || {
        rabz::app::drive(strategy, cfg, autolist, output, None, stop).map(|_| ())
    });
    match result {
        Ok(()) => 0,
        Err(error) => fail(&format!(
            "диспетчер служб не принял программу ({error}): службу запускают через «rabz start»"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_path_may_not_exist_yet() {
        // Журнала службы до первого запуска нет: путь строится по папке.
        let dir = std::env::temp_dir().join(format!("rabz-path-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("service.log");
        assert!(!log.exists());
        let full = absolute_or_new(&log).unwrap();
        assert_eq!(full, plain(dir.canonicalize().unwrap()).join("service.log"));
        // Без префикса `\\?\`: путь читаем в командной строке службы.
        assert!(!full.to_string_lossy().starts_with(r"\\?\"));
        // Когда файл появился, оба способа дают один путь.
        std::fs::write(&log, b"x").unwrap();
        assert_eq!(absolute(&log).unwrap(), full);
        // Папки нет - ошибки не прячем.
        assert!(absolute_or_new(&dir.join("no-such-dir").join("x.log")).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    fn arg(text: &str) -> String {
        text.to_owned()
    }

    #[test]
    fn flags_win_over_the_settings_file() {
        let dir = std::env::temp_dir().join(format!("rabz-setup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("rabz.toml");
        std::fs::write(
            &file,
            "strategy = 'from-file.toml'\nlists = 'lists'\nlog = \"debug\"\n",
        )
        .unwrap();
        let settings = arg(file.to_str().unwrap());

        // Только --settings: всё берётся из файла, пути — от его папки.
        let opts = parse_options(&[arg("--settings"), settings.clone()]).unwrap();
        let chosen = setup(&opts).unwrap();
        assert_eq!(chosen.strategy, Some(dir.join("from-file.toml")));
        assert_eq!(chosen.lists, Some(dir.join("lists")));
        assert_eq!(chosen.level, Level::Debug);
        assert_eq!(chosen.settings.file, Some(file.clone()));

        // Ключи сильнее файла.
        let opts = parse_options(&[
            arg("--settings"),
            settings.clone(),
            arg("--strategy"),
            arg("flag.toml"),
            arg("--lists"),
            arg("elsewhere"),
            arg("--log-level"),
            arg("ERROR"),
        ])
        .unwrap();
        let chosen = setup(&opts).unwrap();
        assert_eq!(chosen.strategy, Some(PathBuf::from("flag.toml")));
        assert_eq!(chosen.lists, Some(PathBuf::from("elsewhere")));
        assert_eq!(chosen.level, Level::Error);

        // Файл без «lists»: папка листов — от base стратегии.
        std::fs::write(&file, "log = 'error'\n").unwrap();
        let chosen =
            setup(&parse_options(&[arg("--settings"), settings.clone()]).unwrap()).unwrap();
        assert_eq!(chosen.strategy, None);
        assert_eq!(chosen.lists, None);
        assert_eq!(chosen.level, Level::Error);

        // Журнал службы по умолчанию — рядом с настройками, без них — рядом со стратегией.
        assert_eq!(
            home_dir(&chosen, &dir.join("strategies").join("s.toml")),
            dir
        );
        let bare = Setup {
            settings: Settings::default(),
            strategy: None,
            lists: None,
            level: Level::Info,
            replaced: None,
        };
        assert_eq!(
            home_dir(&bare, &dir.join("strategies").join("s.toml")),
            dir.join("strategies")
        );

        // Неизвестный уровень журнала — ошибка с подсказкой.
        assert!(parse_options(&[arg("--log-level"), arg("trace")]).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn profile_keys_replace_the_file_strategy() {
        let dir = std::env::temp_dir().join(format!("rabz-profile-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("rabz.toml");
        // Стратегии из файла нет на диске: пока её заменяют ключи, она и не читается.
        std::fs::write(&file, "strategy = 'from-file.toml'\nlog = \"debug\"\n").unwrap();
        let settings = arg(file.to_str().unwrap());
        let hosts = dir.join("hosts.txt");
        std::fs::write(&hosts, "example.com\n").unwrap();
        let list = arg(hosts.to_str().unwrap());

        // Параметры профиля в ключах: файл даёт только то, чего ключи не задают.
        let opts = parse_options(&[
            arg("--settings"),
            settings.clone(),
            arg("--hostlist"),
            list.clone(),
        ])
        .unwrap();
        let (strategy, _, chosen) = load_strategy(&opts).unwrap();
        assert_eq!(strategy.name, "командная строка");
        assert_eq!(chosen.replaced, Some(dir.join("from-file.toml")));
        assert_eq!(chosen.level, Level::Debug);

        // Ни ключей профиля, ни --strategy: стратегия из файла читается как обычно.
        let opts = parse_options(&[arg("--settings"), settings.clone()]).unwrap();
        let chosen = setup(&opts).unwrap();
        assert_eq!(chosen.replaced, None);
        assert_eq!(chosen.strategy, Some(dir.join("from-file.toml")));

        // Явный --strategy с параметрами профиля — по-прежнему ошибка.
        let opts =
            parse_options(&[arg("--strategy"), arg("flag.toml"), arg("--hostlist"), list]).unwrap();
        let error = load_strategy(&opts).err().unwrap_or_default();
        assert!(error.contains("--strategy нельзя смешивать с параметрами профиля"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn tester_takes_the_profile_from_keys_like_run() {
        let dir = std::env::temp_dir().join(format!("rabz-tester-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("lists")).unwrap();
        std::fs::write(
            dir.join("lists/hosts.txt"),
            "example.com
",
        )
        .unwrap();
        // Файл настроек называет стратегию, которой нет: пока её заменяют ключи, она и не читается.
        std::fs::write(
            dir.join("rabz.toml"),
            "strategy = 'from-file.toml'
",
        )
        .unwrap();
        let settings = arg(dir.join("rabz.toml").to_str().unwrap());
        let list = arg(dir.join("lists/hosts.txt").to_str().unwrap());

        let opts = parse_options(&[
            arg("--settings"),
            settings.clone(),
            arg("--hostlist"),
            list.clone(),
        ])
        .unwrap();
        let chosen = strategies_to_test(&opts, &[], &setup(&opts).unwrap()).unwrap();
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].name, "командная строка");

        // Ключи воздействия — как mode в файле: список заменяет фейк по умолчанию,
        // разрезу без позиций достаётся второй байт.
        let opts = parse_options(&[
            arg("--settings"),
            settings.clone(),
            arg("--hostlist"),
            list.clone(),
            arg("--mode"),
            arg("syndata,multidisorder"),
        ])
        .unwrap();
        let chosen = strategies_to_test(&opts, &[], &setup(&opts).unwrap()).unwrap();
        let actions = &chosen[0].profiles[0].actions;
        let kinds: Vec<ActionKind> = actions.iter().map(|action| action.kind).collect();
        assert_eq!(kinds, [ActionKind::Syndata, ActionKind::Multidisorder]);
        assert_eq!(actions[1].args.positions, [SplitPos::after(2)]);
        // Отдельный ключ добавляет разрез к фейку, позиция — своя.
        let opts = parse_options(&[
            arg("--settings"),
            settings.clone(),
            arg("--hostlist"),
            list,
            arg("--multidisorder"),
            arg("--split-pos"),
            arg("5"),
        ])
        .unwrap();
        let chosen = strategies_to_test(&opts, &[], &setup(&opts).unwrap()).unwrap();
        let actions = &chosen[0].profiles[0].actions;
        let kinds: Vec<ActionKind> = actions.iter().map(|action| action.kind).collect();
        assert_eq!(kinds, [ActionKind::Fake, ActionKind::Multidisorder]);
        assert_eq!(actions[1].args.positions, [SplitPos::after(5)]);
        let bad = parse_options(&[arg("--mode"), arg("fake,rst")]);
        assert!(
            bad.err()
                .unwrap_or_default()
                .contains("неизвестное воздействие «rst»")
        );

        let error = strategies_to_test(&opts, &[PathBuf::from("x.toml")], &setup(&opts).unwrap())
            .unwrap_err();
        assert!(error.contains("--strategy нельзя смешивать с параметрами профиля"));

        // Ни того, ни другого — стратегия из файла настроек.
        std::fs::write(
            dir.join("from-file.toml"),
            "name = \"из файла\"
[files]
base = \".\"
[[profile]]
name = \"p\"
proto = \"tcp\"
hostlist = [\"hosts.txt\"]
[[profile.desync]]
action = \"fake\"
blob = \"0x00000000\"
",
        )
        .unwrap();
        let opts = parse_options(&[arg("--settings"), settings]).unwrap();
        let setup = setup(&opts).unwrap();
        let chosen = strategies_to_test(&opts, &[], &setup).unwrap();
        assert_eq!(chosen[0].name, "из файла");
        let both = strategies_to_test(
            &opts,
            &[dir.join("from-file.toml"), dir.join("from-file.toml")],
            &setup,
        )
        .unwrap();
        assert_eq!(both.len(), 2, "ключ --strategy можно повторять");
        let _ = std::fs::remove_dir_all(dir);
    }
}
