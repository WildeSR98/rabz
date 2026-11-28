//! Утилита командной строки движка rabz.
//!
//! ```text
//! rabz run     --hostlist ФАЙЛ [--ipset ФАЙЛ] [настройки]   запустить движок
//! rabz filters [настройки]                                 напечатать фильтры шардов
//! rabz lists  --hostlist ФАЙЛ [--ipset ФАЙЛ]               проверить листы и замерить поиск
//! ```

use std::hint::black_box;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rabz::config::{Config, DesyncConfig};
use rabz::desync::IpIdMode;
use rabz::engine::{Engine, WorkerReport};
use rabz::lists::{HostList, IpSet, Lists};
use rabz::shard::ShardPlan;
use rabz::stats::StatsSnapshot;

const USAGE: &str = "\
rabz — движок обхода DPI

Использование:
  rabz run     --hostlist ФАЙЛ [--ipset ФАЙЛ] [настройки]   запустить движок
  rabz filters [настройки]                                 напечатать фильтры шардов
  rabz lists  --hostlist ФАЙЛ [--ipset ФАЙЛ]               проверить листы и замерить поиск

Листы можно указывать несколько раз — записи объединяются.
Настройки:
  --shards N            число шардов (по умолчанию — по числу логических процессоров)
  --tcp-ports 80,443    порты назначения TCP (по умолчанию 443)
  --udp-ports 443       порты назначения UDP (по умолчанию 443)
  --tls-record-only     перехватывать только сегменты с записью рукопожатия TLS
  --tcp-ipset           применять воздействие к TCP и по адресу назначения
  --no-udp-ipset        не сверять UDP с ипсетом
  --batch N             максимальный размер пачки, 1..=255 (по умолчанию 32)
  --queue-length N      длина очереди хендла, 32..=16384 (по умолчанию 16384)
  --queue-time N        время жизни пакета в очереди, мс, 100..=16000 (по умолчанию 2000)
  --queue-size N        объём очереди хендла, байт, 65535..=33554432 (по умолчанию максимум)
  --fake FILE|original   файл с содержимым фейка (можно несколько) либо копия запроса
  --repeats N            сколько раз отправить каждый фейк, 0..=16 (по умолчанию 1)
  --fake-ttl N           TTL фейка, 0 — как у запроса (по умолчанию 7)
  --fake-seq-offset N    сдвиг номера последовательности фейка (по умолчанию 0)
  --fake-len N           байт нагрузки во фейке-копии, 0 — весь (по умолчанию 0)
  --fooling ts           фейк уходит с TSval, сдвинутым назад, и сервер его отбрасывает
  --split-pos LIST       позиции разреза через запятую, например 1; без — не резать
  --seqovl N             перекрытие номера последовательности первого сегмента (по умолчанию 0)
  --seqovl-pattern FILE  шаблон перекрытия; без него — нули
  --ip-id seq|zero       идентификатор IPv4 у сгенерированных пакетов (по умолчанию seq)
  --cache-bits N        логарифм числа ячеек кэша воркера (по умолчанию 12)
  --priority N          приоритет хендлов WinDivert, −30000..=30000 (по умолчанию 0)
  --duration N          секунд работы, затем штатная остановка; 0 — до Ctrl+C (по умолчанию 0)
";

/// Настройки и файлы листов, взятые из аргументов командной строки.
struct Options {
    hostlists: Vec<PathBuf>,
    ipsets: Vec<PathBuf>,
    cfg: Config,
    /// Секунд работы до штатной остановки; 0 — до Ctrl+C.
    duration_secs: u64,
    /// Фейки берутся из самих запросов (`--fake original`).
    original_fake: bool,
    /// Длина перекрытия первого сегмента разреза.
    seqovl: usize,
    /// Шаблон перекрытия из файла.
    seqovl_pattern: Option<Vec<u8>>,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("run") => cmd_run(&args[1..]),
        Some("filters") => cmd_filters(&args[1..]),
        Some("lists") => cmd_lists(&args[1..]),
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
        hostlists: Vec::new(),
        ipsets: Vec::new(),
        cfg: Config::default(),
        duration_secs: 0,
        original_fake: false,
        seqovl: 0,
        seqovl_pattern: None,
    };
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let cfg = &mut opts.cfg;
        match flag {
            "--hostlist" => opts
                .hostlists
                .push(PathBuf::from(value(args, &mut i, flag)?)),
            "--ipset" => opts.ipsets.push(PathBuf::from(value(args, &mut i, flag)?)),
            "--shards" => cfg.shards = Some(number(args, &mut i, flag)?),
            "--tcp-ports" => cfg.tcp_ports = ports(args, &mut i, flag)?,
            "--udp-ports" => cfg.udp_ports = ports(args, &mut i, flag)?,
            "--tls-record-only" => cfg.tls_record_only = true,
            "--tcp-ipset" => cfg.tcp_ipset = true,
            "--no-udp-ipset" => cfg.udp_ipset = false,
            "--batch" => cfg.batch = number(args, &mut i, flag)?,
            "--queue-length" => cfg.queue.length = number(args, &mut i, flag)?,
            "--queue-time" => cfg.queue.time_ms = number(args, &mut i, flag)?,
            "--queue-size" => cfg.queue.size_bytes = number(args, &mut i, flag)?,
            "--fake" => {
                let what = value(args, &mut i, flag)?;
                if what == "original" {
                    opts.original_fake = true;
                } else {
                    let bytes = std::fs::read(what)
                        .map_err(|error| format!("не удалось прочитать фейк {what}: {error}"))?;
                    cfg.desync.fake_blobs.push(bytes);
                }
            }
            "--repeats" => cfg.desync.fake_repeats = number(args, &mut i, flag)?,
            // Ноль — TTL как у запроса.
            "--fake-ttl" => {
                let ttl: u8 = number(args, &mut i, flag)?;
                cfg.desync.fake_ttl = (ttl != 0).then_some(ttl);
            }
            "--fake-seq-offset" => {
                cfg.desync.fake_seq_offset = number(args, &mut i, flag)?;
            }
            "--fake-len" => cfg.desync.fake_len = number(args, &mut i, flag)?,
            "--fooling" => {
                let what = value(args, &mut i, flag)?;
                if what != "ts" {
                    return Err(format!("неизвестное дурение «{what}»: есть только ts"));
                }
                cfg.desync.fooling_ts = true;
            }
            "--split-pos" => cfg.desync.split_positions = numbers(args, &mut i, flag)?,
            "--seqovl" => opts.seqovl = number(args, &mut i, flag)?,
            "--seqovl-pattern" => {
                let file = value(args, &mut i, flag)?;
                let pattern = std::fs::read(file)
                    .map_err(|error| format!("не удалось прочитать шаблон {file}: {error}"))?;
                opts.seqovl_pattern = Some(pattern);
            }
            "--ip-id" => {
                let what = value(args, &mut i, flag)?;
                cfg.desync.ip_id = match what {
                    "seq" => IpIdMode::Seq,
                    "zero" => IpIdMode::Zero,
                    _ => return Err(format!("неизвестный режим ip_id «{what}»: seq или zero")),
                };
            }
            "--cache-bits" => cfg.cache_bits = number(args, &mut i, flag)?,
            "--priority" => cfg.priority = number(args, &mut i, flag)?,
            "--duration" => opts.duration_secs = number(args, &mut i, flag)?,
            other => return Err(format!("неизвестный параметр «{other}»")),
        }
        i += 1;
    }
    if opts.original_fake && !opts.cfg.desync.fake_blobs.is_empty() {
        return Err("--fake original нельзя смешивать с файлами фейков".to_owned());
    }
    if opts.seqovl > 0 && opts.cfg.desync.split_positions.is_empty() {
        return Err("--seqovl задано без --split-pos: перекрытие относится к разрезу".to_owned());
    }
    let pattern = opts.seqovl_pattern.as_deref().unwrap_or(&[]);
    opts.cfg.desync.split_overlap = DesyncConfig::overlap_from(pattern, opts.seqovl);
    opts.cfg.validate()?;
    Ok(opts)
}

/// Список чисел через запятую.
fn numbers(args: &[String], i: &mut usize, flag: &str) -> Result<Vec<usize>, String> {
    let text = value(args, i, flag)?;
    let mut values = Vec::new();
    for part in text.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let number: usize = part
            .parse()
            .map_err(|_| format!("после «{flag}» должно быть число, а идёт «{part}»"))?;
        values.push(number);
    }
    Ok(values)
}

/// Значение параметра — следующий аргумент.
fn value<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| format!("у параметра «{flag}» нет значения"))
}

fn number<T: std::str::FromStr>(args: &[String], i: &mut usize, flag: &str) -> Result<T, String> {
    let text = value(args, i, flag)?;
    text.parse()
        .map_err(|_| format!("после «{flag}» должно быть число, а идёт «{text}»"))
}

fn ports(args: &[String], i: &mut usize, flag: &str) -> Result<Vec<u16>, String> {
    let text = value(args, i, flag)?;
    let mut ports = Vec::new();
    for part in text.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let port: u16 = part
            .parse()
            .map_err(|_| format!("после «{flag}» должен быть порт, а идёт «{part}»"))?;
        if !ports.contains(&port) {
            ports.push(port);
        }
    }
    Ok(ports)
}

/// Читает листы и собирает их в [`Lists`].
fn load_lists(opts: &Options) -> Result<Lists, String> {
    let hostlist = HostList::from_text(&read_files(&opts.hostlists, "хостлист")?);
    let ipset = IpSet::from_text(&read_files(&opts.ipsets, "ипсет")?);
    if hostlist.skipped > 0 {
        eprintln!(
            "Пропущено строк хостлиста, которые не удалось разобрать: {}",
            hostlist.skipped
        );
    }
    if ipset.skipped > 0 {
        eprintln!(
            "Пропущено строк ипсета, которые не удалось разобрать: {}",
            ipset.skipped
        );
    }
    Ok(Lists::new(hostlist, ipset))
}

fn read_files(paths: &[PathBuf], what: &str) -> Result<String, String> {
    let mut text = String::new();
    for path in paths {
        let bytes = std::fs::read(path)
            .map_err(|error| format!("не удалось прочитать {what} {}: {error}", path.display()))?;
        text.push_str(&String::from_utf8_lossy(&bytes));
        text.push('\n');
    }
    Ok(text)
}

fn cmd_filters(args: &[String]) -> u8 {
    let opts = match parse_options(args) {
        Ok(opts) => opts,
        Err(message) => return fail(&message),
    };
    let plan = ShardPlan::for_config(&opts.cfg);
    println!("Шардов (воркеров): {}", plan.count());
    print!("{plan}");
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

fn cmd_lists(args: &[String]) -> u8 {
    let opts = match parse_options(args) {
        Ok(opts) => opts,
        Err(message) => return fail(&message),
    };
    let started = Instant::now();
    let lists = match load_lists(&opts) {
        Ok(lists) => lists,
        Err(message) => return fail(&message),
    };
    println!(
        "Листы прочитаны за {} мс: хостлист — {} записей, ипсет — {} записей",
        started.elapsed().as_millis(),
        lists.hostlist.len(),
        lists.ipset.len()
    );

    // Первые записи хостлиста — это гарантированные попадания; имя с приставкой — промах.
    let hits: Vec<Vec<u8>> = read_files(&opts.hostlists, "хостлист")
        .unwrap_or_default()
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
    let misses: Vec<Vec<u8>> = hits
        .iter()
        .map(|name| [b"absent-".as_slice(), name].concat())
        .collect();
    if !hits.is_empty() {
        // Проверка на всех пробах — отдельно от замера времени: счётчики в замере
        // не нужны, а случайный u8 переполнился бы молча.
        let mut failed = Vec::new();
        let mut unexpected = Vec::new();
        let mut misses_ok = 0usize;
        for (hit_probe, miss_probe) in hits.iter().zip(&misses) {
            if !lists.hostlist.contains_ignore_ascii_case(hit_probe) {
                failed.push(String::from_utf8_lossy(hit_probe).into_owned());
            }
            if lists.hostlist.contains_ignore_ascii_case(miss_probe) {
                // Проба с приставкой оказалась в списке — обычно попала под запись-суффикс.
                unexpected.push(String::from_utf8_lossy(miss_probe).into_owned());
            } else {
                misses_ok += 1;
            }
        }
        let mut k = 0;
        let hit = ns_per_op(
            || {
                let found = lists
                    .hostlist
                    .contains_ignore_ascii_case(black_box(&hits[k]));
                k = (k + 1) % hits.len();
                found
            },
            200_000,
        );
        let mut k = 0;
        let miss = ns_per_op(
            || {
                let found = lists
                    .hostlist
                    .contains_ignore_ascii_case(black_box(&misses[k]));
                k = (k + 1) % misses.len();
                found
            },
            200_000,
        );
        println!(
            "Хостлист, {} записей: попадание {hit:.0} нс, промах {miss:.0} нс",
            lists.hostlist.len()
        );
        println!(
            "  пробы: {} на попадание (не найдено {}), {} на промах (найдено {})",
            hits.len(),
            failed.len(),
            misses.len(),
            misses.len() - misses_ok
        );
        if !failed.is_empty() {
            println!("  не найдены, хотя взяты из списка: {}", failed.join(", "));
        }
        if !unexpected.is_empty() {
            println!(
                "  найдены, хотя должны были промахнуться: {}",
                unexpected.join(", ")
            );
        }
    }
    let addresses: Vec<std::net::IpAddr> = read_files(&opts.ipsets, "ипсет")
        .unwrap_or_default()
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
                let found = lists.ipset.contains(black_box(addresses[k]));
                k = (k + 1) % addresses.len();
                found
            },
            200_000,
        );
        println!(
            "Ипсет, {} записей: попадание {hit:.0} нс",
            lists.ipset.len()
        );
    }
    0
}

fn cmd_run(args: &[String]) -> u8 {
    let opts = match parse_options(args) {
        Ok(opts) => opts,
        Err(message) => return fail(&message),
    };
    let lists = match load_lists(&opts) {
        Ok(lists) => lists,
        Err(message) => return fail(&message),
    };
    let plan = ShardPlan::for_config(&opts.cfg);
    println!(
        "Шардов: {}, размер пачки: {}, очередь хендла: {} пакетов / {} МБ",
        plan.count(),
        opts.cfg.batch,
        opts.cfg.queue.length,
        opts.cfg.queue.size_bytes / 1_048_576
    );
    println!(
        "Хостлист: {} записей, ипсет: {} записей",
        lists.hostlist.len(),
        lists.ipset.len()
    );
    let d = &opts.cfg.desync;
    let fakes = if d.fake_blobs.is_empty() {
        format!("копия запроса ×{}", d.fake_repeats)
    } else {
        format!("{} файл(ов) ×{}", d.fake_blobs.len(), d.fake_repeats)
    };
    let ttl = match d.fake_ttl {
        Some(ttl) => ttl.to_string(),
        None => "как у запроса".to_owned(),
    };
    let split = if d.split_positions.is_empty() {
        "выключен".to_owned()
    } else {
        let positions = d
            .split_positions
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let overlap = if d.split_overlap.is_empty() {
            String::new()
        } else {
            format!(", перекрытие {} байт", d.split_overlap.len())
        };
        format!("{positions}{overlap}")
    };
    let fooling = if d.fooling_ts { "вкл" } else { "выкл" };
    println!(
        "Воздействия: фейки — {fakes}, TTL фейка {ttl}, дурение по таймштампу {fooling}, ip_id {:?}; разрез: {split}",
        d.ip_id
    );

    let engine = match Engine::start(opts.cfg, Arc::new(lists)) {
        Ok(engine) => engine,
        Err(error) => return fail(&error.to_string()),
    };
    let ctrl_c = rabz::console::CtrlCGuard::install();
    if !ctrl_c.is_installed() {
        eprintln!("Ctrl+C не перехватывается: остановка — закрытием окна.");
    }
    let deadline =
        (opts.duration_secs > 0).then(|| Instant::now() + Duration::from_secs(opts.duration_secs));
    if deadline.is_some() {
        println!(
            "Движок запущен на {} с, затем остановится сам.",
            opts.duration_secs
        );
    } else {
        println!("Движок запущен. Для остановки нажмите Ctrl+C.");
    }

    let mut previous: Vec<WorkerReport> = Vec::new();
    let mut last = Instant::now();
    let not_yet = |deadline: Option<Instant>| deadline.is_none_or(|at| Instant::now() < at);
    while !rabz::console::stop_requested() && !engine.is_failed() && not_yet(deadline) {
        std::thread::sleep(Duration::from_millis(250));
        if last.elapsed() >= Duration::from_secs(5) {
            let now = engine.stats();
            print_rates(&now, &previous, last.elapsed());
            previous = now;
            last = Instant::now();
        }
    }

    let outcome = engine.wait();
    println!("\nДвижок остановлен.");
    let totals = outcome.totals();
    println!(
        "Всего: принято {} пакетов в {} пачках (в среднем {:.1}), отправлено {}, фейков {}, разрезов {}",
        totals.recv,
        totals.batches,
        ratio(totals.recv, totals.batches),
        totals.sent,
        totals.fakes,
        totals.splits
    );
    println!(
        "Кэш: попаданий {} из {} ({:.1}%), потеряно {}, ошибок {}, фейки без таймштампа {}",
        totals.cache_hits,
        totals.cache_hits + totals.cache_misses,
        100.0 * ratio(totals.cache_hits, totals.cache_hits + totals.cache_misses),
        totals.dropped,
        totals.errors,
        totals.fakes_skipped
    );
    let max = outcome
        .workers
        .iter()
        .map(|worker| worker.index)
        .max()
        .unwrap_or(0);
    if max > 0 {
        let shares: Vec<String> = outcome
            .workers
            .iter()
            .map(|worker| {
                format!(
                    "{}: {:.1}%",
                    worker.index,
                    100.0 * ratio(worker.stats.recv, totals.recv)
                )
            })
            .collect();
        println!("Распределение приёма по шардам: {}", shares.join(", "));
    }
    if let Some(error) = outcome.error {
        return fail(&error);
    }
    if outcome.panicked {
        return fail("воркер завершился паникой");
    }
    0
}

/// `a / b`, а при `b == 0` — ноль.
fn ratio(a: u64, b: u64) -> f64 {
    if b == 0 { 0.0 } else { a as f64 / b as f64 }
}

fn print_rates(now: &[WorkerReport], previous: &[WorkerReport], window: Duration) {
    let sum = |workers: &[WorkerReport]| {
        workers
            .iter()
            .fold(StatsSnapshot::default(), |acc, worker| {
                acc.plus(worker.stats)
            })
    };
    let (total, before) = (sum(now), sum(previous));
    let per_sec = |field: fn(&StatsSnapshot) -> u64| {
        (field(&total) - field(&before)) as f64 / window.as_secs_f64().max(0.001)
    };
    println!(
        "{:>8.0} пакет/с  {:>8.0} отпр/с  {:>6.0} фейк/с  {:>5.0} разр/с  кэш {:>5.1}% попаданий  потеряно {}  ошибок {}",
        per_sec(|stats| stats.recv),
        per_sec(|stats| stats.sent),
        per_sec(|stats| stats.fakes),
        per_sec(|stats| stats.splits),
        100.0 * ratio(total.cache_hits, total.cache_hits + total.cache_misses),
        total.dropped,
        total.errors
    );
    // По шардам: видно, что ядро раскладывает пакеты по хендлам, а не валит всё в один.
    if now.len() > 1 {
        let window_recv = total.recv - before.recv;
        let shares: Vec<String> = now
            .iter()
            .map(|worker| {
                let got = worker.stats.recv.saturating_sub(
                    previous
                        .iter()
                        .find(|old| old.index == worker.index)
                        .map_or(0, |old| old.stats.recv),
                );
                format!("{}:{}", worker.index, got)
            })
            .collect();
        println!(
            "         по шардам (пакетов за интервал): {}  всего {}",
            shares.join("  "),
            window_recv
        );
    }
}
