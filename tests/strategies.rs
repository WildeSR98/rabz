//! Все файлы стратегий из папки репозитория загружаются и несут то, что было
//! в командах сборки запрета 2.0.0, — приёмка этапа 1 плана «движок на язык
//! zapret2».
//!
//! Листы и заготовки лежат в сборке запрета, которой в репозитории нет, поэтому
//! для каждого файла строится временное дерево с заглушками: каждый лист —
//! две записи, каждая заготовка — один и тот же ClientHello.

use rabz::config::{Action, ActionKind, IpIdMode, PayloadFilter, Range, SplitPos};
use rabz::strategy::{L7Filter, Profile, Proto, Strategy};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn strategies_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("strategies")
}

fn strategy_files() -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(strategies_dir())
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "toml"))
        .collect();
    files.sort();
    files
}

/// Слова в кавычках, не разделённые путём: имена листов.
fn quoted_names(text: &str) -> impl Iterator<Item = &str> {
    text.split('"').skip(1).step_by(2)
}

/// Заглушка заготовки: настоящий ClientHello — правки `tls_mod` при загрузке
/// требуют ClientHello с именем.
fn stub_blob() -> Vec<u8> {
    rabz::testutil::client_hello("www.microsoft.com", 0)
}

/// Временное дерево с теми же файлами стратегий и заглушками вместо сборки.
/// `tag` различает деревья параллельных проверок.
fn stub_tree(tag: &str, files: &[PathBuf]) -> PathBuf {
    let root = std::env::temp_dir().join(format!("rabz-strategies-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for sub in ["strategies", "bin", "lists"] {
        std::fs::create_dir_all(root.join(sub)).unwrap();
    }
    let blob = stub_blob();
    for file in files {
        let text = std::fs::read_to_string(file).unwrap();
        std::fs::write(
            root.join("strategies").join(file.file_name().unwrap()),
            &text,
        )
        .unwrap();
        // Заготовки: всё, что идёт после «bin/» до кавычки.
        for tail in text.split("bin/").skip(1) {
            let name: String = tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || "_.-".contains(*c))
                .collect();
            if name.is_empty() {
                continue;
            }
            std::fs::write(root.join("bin").join(&name), &blob).unwrap();
        }
        // Листы: имена файлов в кавычках без пути.
        for name in
            quoted_names(&text).filter(|name| name.ends_with(".txt") && !name.contains(['/', '\\']))
        {
            std::fs::write(
                root.join("lists").join(name),
                "example.com\nwww.youtube.com\n142.250.0.0/15\n",
            )
            .unwrap();
        }
    }
    root
}

fn load(root: &Path, name: &str) -> Strategy {
    Strategy::load(
        &root.join("strategies").join(name),
        Some(&root.join("lists")),
    )
    .unwrap_or_else(|error| panic!("{name}: {error}"))
}

fn profile<'a>(strategy: &'a Strategy, name: &str) -> &'a Profile {
    strategy
        .profiles
        .iter()
        .find(|profile| profile.name == name)
        .unwrap_or_else(|| {
            panic!(
                "нет профиля «{name}»: {}",
                strategy
                    .profiles
                    .iter()
                    .map(|profile| profile.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })
}

fn kinds(profile: &Profile) -> Vec<ActionKind> {
    profile.actions.iter().map(|action| action.kind).collect()
}

fn action(profile: &Profile, kind: ActionKind) -> Option<&Action> {
    profile.actions.iter().find(|action| action.kind == kind)
}

fn text_of(strategy: &Strategy) -> String {
    strategy
        .profiles
        .iter()
        .map(rabz::strategy::describe)
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn every_strategy_file_loads() {
    let files = strategy_files();
    // 24 стратегии сборки и файл, воспроизводящий службу запрета 2.0.0.
    assert_eq!(files.len(), 25, "{files:#?}");
    assert!(
        files
            .iter()
            .any(|file| file.ends_with("general-alt14.toml"))
    );

    let root = stub_tree("all", &files);
    for file in &files {
        let name = file.file_name().unwrap().to_string_lossy();
        let strategy = load(&root, &name);
        let profiles = &strategy.profiles;
        assert!(
            (7..=11).contains(&profiles.len()),
            "{name}: {} профилей",
            profiles.len()
        );
        // Профили — в порядке команды winws2: Youtube WS, QUIC по хостлисту, голос Discord.
        assert_eq!(profiles[0].name, "GooglevideoWS", "{name}");
        assert_eq!(profiles[0].proto, Proto::Tcp, "{name}");
        assert_eq!(
            kinds(&profiles[0])[..3],
            [
                ActionKind::WssizeFirstRetry,
                ActionKind::WssizeCompensate,
                ActionKind::Wssize
            ]
        );
        assert_eq!(profiles[1].name, "Domain Quic", "{name}");
        assert_eq!(profiles[1].proto, Proto::Udp, "{name}");
        assert!(
            profiles[1].hostlist.is_some()
                && profiles[1].hostlist_exclude.is_some()
                && profiles[1].ipset_exclude.is_some(),
            "{name}"
        );
        assert_eq!(profiles[2].name, "Discord Voice", "{name}");
        assert_eq!(profiles[2].proto, Proto::Udp, "{name}");
        assert_eq!(
            profiles[2].l7[..2],
            [L7Filter::Discord, L7Filter::Stun],
            "{name}"
        );
        // Игровой фильтр выключен, как в service.bat по умолчанию.
        let games = profiles
            .iter()
            .filter(|profile| profile.name.starts_with("GameFilter"));
        assert_eq!(games.clone().count(), 2, "{name}");
        for game in games {
            assert_eq!(game.ports.len(), 1, "{name}: {}", game.name);
            assert!(
                game.matches_port(12) && !game.matches_port(1024),
                "{name}: {}",
                game.name
            );
        }
        // Порты профилей — в перехвате: без них профиль ничего не увидит.
        let capture = strategy.capture();
        assert!(
            capture.tcp.iter().any(|range| range.contains(443)),
            "{name}"
        );
        assert!(
            capture.udp.iter().any(|range| range.contains(443)),
            "{name}"
        );
        // Источники обновления листов те же, что у службы запрета.
        assert_eq!(strategy.update.sources.len(), 5, "{name}");
        // Автолист ведёт профиль доменов с общим хостлистом — он есть во всех стратегиях.
        assert_eq!(
            strategy.autolist_file,
            Some(root.join("lists").join("list-auto.txt")),
            "{name}"
        );
        assert_eq!(
            profiles
                .iter()
                .filter(|profile| profile.autolist)
                .map(|profile| profile.name.as_str())
                .collect::<Vec<_>>(),
            ["Domain TLS"],
            "{name}"
        );
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn strategies_are_pairwise_different() {
    let files = strategy_files();
    let mut texts = BTreeSet::new();
    for file in &files {
        if file
            .file_name()
            .is_some_and(|name| name == "zapret-discord-youtube-2.0.0.toml")
        {
            continue;
        }
        let text = std::fs::read_to_string(file).unwrap();
        let body: String = text
            .lines()
            .filter(|line| !line.starts_with('#') && !line.starts_with("name = "))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            texts.insert(body),
            "{} повторяет другую стратегию",
            file.display()
        );
    }
    assert_eq!(texts.len(), 24);
}

#[test]
fn the_service_file_is_general_under_its_own_name() {
    let files = ["general.toml", "zapret-discord-youtube-2.0.0.toml"]
        .map(|name| strategies_dir().join(name));
    let root = stub_tree("service", &files);
    let general = load(&root, "general.toml");
    let service = load(&root, "zapret-discord-youtube-2.0.0.toml");
    assert_eq!(general.name, "general");
    assert_eq!(service.name, "zapret-discord-youtube-2.0.0");
    assert_eq!(text_of(&general), text_of(&service));
    assert_eq!(general.profiles.len(), 10);
    assert_eq!(
        service.autolist_file,
        Some(root.join("lists").join("list-auto.txt"))
    );
    assert_eq!(service.ipcache_lifetime, None);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn general_splits_the_client_hello_with_an_overlap_from_a_blob() {
    // general.bat: Youtube — multisplit:pos=1:seqovl=681:seqovl_pattern=tls_google:ip_id=zero.
    let files = [strategies_dir().join("general.toml")];
    let root = stub_tree("general", &files);
    let strategy = load(&root, "general.toml");
    let youtube = profile(&strategy, "Youtube");
    assert_eq!(kinds(youtube), [ActionKind::Multisplit]);
    let split = &youtube.actions[0];
    assert_eq!(split.args.positions, [SplitPos::after(1)]);
    assert_eq!(split.standard.ip_id, IpIdMode::Zero);
    // Перекрытие — 681 байт шаблона, повторяемого по кругу.
    let pattern = stub_blob();
    assert_eq!(split.args.overlap.len(), 681);
    assert!(
        split
            .args
            .overlap
            .iter()
            .enumerate()
            .all(|(at, byte)| *byte == pattern[at % pattern.len()])
    );
    // У доменов — HTTP и TLS одним разрезом, у медиа Discord — без ip_id.
    assert_eq!(
        profile(&strategy, "Domain TLS").actions[0]
            .standard
            .payload
            .names(),
        ["tls_client_hello", "http_req"]
    );
    assert_eq!(
        profile(&strategy, "Discord Media").actions[0]
            .standard
            .ip_id,
        IpIdMode::Seq
    );
    // Голос Discord: фейк на обнаружение адреса и STUN.
    assert_eq!(
        profile(&strategy, "Discord Voice").actions[0]
            .standard
            .payload
            .names(),
        ["discord_ip_discovery", "stun"]
    );
    // Игровой фильтр: предел — первые три пакета направления.
    assert_eq!(
        profile(&strategy, "GameFilter TCP").actions[0]
            .standard
            .out_range
            .to_string(),
        "-n3"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn alt_fakes_split_with_the_builtin_client_hello() {
    // general (ALT): fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com, fakedsplit с nofake4.
    let files = [strategies_dir().join("general-alt.toml")];
    let root = stub_tree("alt", &files);
    let strategy = load(&root, "general-alt.toml");
    let youtube = profile(&strategy, "Youtube");
    assert_eq!(kinds(youtube), [ActionKind::Fake, ActionKind::Fakedsplit]);
    let fake = &youtube.actions[0];
    // Встроенный ClientHello с заменённым именем: «www.microsoft.com» → «www.google.com»;
    // запись читается целиком — её длина в заголовке тоже уменьшилась (снимок ALT: 677 байт).
    assert_eq!(fake.args.blobs.len(), 1);
    assert_eq!(
        rabz::packet::tls::client_hello_sni(&fake.args.blobs[0]),
        Some(b"www.google.com".as_slice())
    );
    assert_eq!(fake.args.blobs[0].len(), 677);
    assert!(fake.args.tls_mod.rnd && fake.args.tls_mod.dup_sid);
    assert_eq!(fake.standard.repeats, 6);
    assert_eq!(fake.standard.tcp_ts, Some(-600_000));
    assert_eq!(fake.standard.ip_id, IpIdMode::Zero);
    let split = &youtube.actions[1];
    assert_eq!(
        split.args.positions,
        [
            SplitPos::after(1),
            SplitPos::parse("sld+1").unwrap(),
            SplitPos::parse("midsld+1").unwrap()
        ]
    );
    assert_eq!(split.args.nofake, [false, false, false, true]);
    assert_eq!(split.args.overlap.len(), 620);
    assert_eq!(split.standard.repeats, 5);
    // Домены без Youtube: второй фейк — заготовка из файла.
    let quic = profile(&strategy, "Domain Quic");
    assert_eq!(
        kinds(quic),
        [ActionKind::Fake, ActionKind::Fake, ActionKind::Send]
    );
    assert_eq!(quic.actions[0].standard.repeats, 4);
    assert_eq!(quic.actions[1].standard.repeats, 1);
    // Игровой фильтр TCP: известные виды до четвёртого пакета, затем только «неизвестно».
    let game = profile(&strategy, "GameFilter TCP");
    assert_eq!(game.actions.len(), 8);
    assert!(
        game.actions
            .iter()
            .all(|act| act.standard.out_range == Range::parse("-n4").unwrap())
    );
    assert_eq!(
        game.actions[5].standard.payload.names(),
        ["unknown"],
        "виды нагрузки — пересечение фильтра профиля и фильтра воздействия"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn special_strategies_keep_what_makes_them_special() {
    let names = [
        "general-alt4.toml",
        "general-alt5.toml",
        "general-alt9.toml",
        "general-alt13.toml",
        "general-exp.toml",
    ];
    let files: Vec<PathBuf> = names
        .iter()
        .map(|name| strategies_dir().join(name))
        .collect();
    let root = stub_tree("special", &files);

    // ALT4: дурение tcp_ts_up — опция Timestamps первой — у фейка; разрез в этой
    // стратегии идёт без него.
    let alt4 = load(&root, "general-alt4.toml");
    let media = profile(&alt4, "Discord Media");
    assert_eq!(kinds(media), [ActionKind::Fake, ActionKind::Multisplit]);
    assert!(media.actions[0].standard.tcp_ts_up && !media.actions[1].standard.tcp_ts_up);
    assert_eq!(media.actions[0].standard.tcp_seq, Some(1000));
    assert_eq!(media.actions[0].standard.tcp_ack, Some(-66000));

    // ALT5: срок жизни кэша адресов, SYN с данными, домены на портах Discord и YouTube.
    let alt5 = load(&root, "general-alt5.toml");
    assert_eq!(alt5.ipcache_lifetime, Some(86400));
    assert_eq!(alt5.profiles.len(), 7);
    let domains = profile(&alt5, "Domain TLS");
    assert!(domains.autolist);
    assert_eq!(kinds(domains)[0], ActionKind::Syndata);
    assert!(domains.matches_port(80) && domains.matches_port(8443) && domains.hostlist.is_some());
    let quic = profile(&alt5, "Domain Quic");
    assert_eq!(
        kinds(quic),
        [ActionKind::Fake, ActionKind::Fake, ActionKind::Udplen]
    );
    let udplen = &quic.actions[2];
    assert_eq!(
        (udplen.args.increment, udplen.args.min, udplen.args.max),
        (32, 1200, 1300)
    );

    // ALT9: hostfakesplit с подписью MD5 у доменов.
    let alt9 = load(&root, "general-alt9.toml");
    let split = action(profile(&alt9, "Domain TLS"), ActionKind::Hostfakesplit).unwrap();
    assert!(split.standard.tcp_md5);
    assert_eq!(split.standard.repeats, 4);

    // ALT13: переход на QUIC 2 и разрез имени с midhost.
    let alt13 = load(&root, "general-alt13.toml");
    assert_eq!(
        kinds(profile(&alt13, "Domain Quic")),
        [ActionKind::Fake, ActionKind::QuicUpgrade]
    );
    let youtube = action(profile(&alt13, "Youtube"), ActionKind::Hostfakesplit).unwrap();
    assert_eq!(youtube.args.midhost, SplitPos::parse("midsld-1"));
    assert_eq!(youtube.args.host.as_deref(), Some("www.google.com"));

    // EXP: QUIC по хостлисту без портов, исключение домена у IP TLS и мёртвые
    // воздействия голоса Discord: фильтр экземпляра «неизвестно» не пересекается
    // с внутренней проверкой функции — без своего `payload` она берёт «известные».
    let exp = load(&root, "general-exp.toml");
    let quic = profile(&exp, "Domain Quic");
    assert_eq!(quic.l7, [L7Filter::Quic]);
    assert!(quic.ports.is_empty());
    let ip_tls = profile(&exp, "IP TLS");
    assert_eq!(
        action(ip_tls, ActionKind::Fake)
            .unwrap()
            .standard
            .payload
            .names(),
        ["tls_client_hello", "http_req"]
    );
    assert!(
        ip_tls
            .hostlist_exclude
            .as_ref()
            .is_some_and(|list| list.contains(b"fonts.googleapis.com"))
    );
    let voice = profile(&exp, "Discord Voice");
    assert_eq!(voice.l7.len(), 3);
    assert_eq!(kinds(voice).len(), 6);
    assert!(
        voice.actions[..3]
            .iter()
            .all(|act| act.standard.payload.names() == ["discord_ip_discovery", "stun"])
    );
    assert!(
        voice.actions[3..]
            .iter()
            .all(|act| act.standard.payload == PayloadFilter::NONE)
    );
    assert!(
        voice.actions[3..]
            .iter()
            .all(|act| act.standard.out_range.to_string() == "-n4")
    );
    let _ = std::fs::remove_dir_all(&root);
}
