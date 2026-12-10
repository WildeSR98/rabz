use super::*;
use crate::config::{Limit, LimitKind, PayloadFilter, TlsFakeMod};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rabz-strategy-{}-{}", std::process::id(), name));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("lists")).unwrap();
    std::fs::create_dir_all(dir.join("bin")).unwrap();
    dir
}

/// Профиль без листов: одно воздействие — фейк в четыре нуля.
const FAKE: &str = "[[profile.desync]]\naction = \"fake\"\nblob = \"0x00000000\"\n";

const SAMPLE: &str = r#"
# пример стратегии
name = "пример"

[[profile]]
name = "youtube"
proto = "tcp"
ports = [443, "1024-65535"]
hostlist = ["hosts.txt", "hosts-user.txt"]
hostlist-domains = ["discord.media"]
hostlist-exclude = ["exclude.txt"]

[[profile.desync]]
action = "fake"
blob = ["bin/tls.bin"]
repeats = 8
tcp-ts = -600000
ip-id = "zero"
out-range = "-n4"

[[profile.desync]]
action = "multisplit"
split-pos = [1]
seqovl = 681
seqovl-pattern = "bin/tls.bin"
ip-id = "zero"
out-range = "-n4"

[[profile]]
name = "games"
proto = "udp"
ipset = ["ips.txt"]
autolist = false

[[profile.desync]]
action = "fake"
blob = ["bin/udp.bin"]
repeats = 12
payload = "all"
out-range = "-n3"

[[profile]]
name = "trap"
proto = "tcp"
ports = [80, 443]
autolist = true

[[profile.desync]]
action = "fake"
blob = ["!"]

[detector]
fail-threshold = 2
fail-window = 30
autolist = "auto.txt"
"#;

fn sample(base: &Path) -> Strategy {
    std::fs::write(base.join("lists/hosts.txt"), "# комментарий\nexample.com\n").unwrap();
    std::fs::write(base.join("lists/hosts-user.txt"), "user.net\n").unwrap();
    std::fs::write(base.join("lists/exclude.txt"), "bad.example.com\n").unwrap();
    std::fs::write(base.join("lists/ips.txt"), "10.0.0.0/8\n").unwrap();
    std::fs::write(base.join("bin/tls.bin"), [0x16u8, 3, 1, 0, 1, 1]).unwrap();
    std::fs::write(base.join("bin/udp.bin"), [7u8; 5]).unwrap();
    Strategy::parse(SAMPLE, base, None).unwrap()
}

#[test]
fn profiles_are_read_with_lists_and_chain() {
    let base = temp_dir("full");
    let strategy = sample(&base);
    assert_eq!(strategy.name, "пример");
    assert_eq!(strategy.profiles.len(), 3);

    let youtube = &strategy.profiles[0];
    assert_eq!(youtube.name, "youtube");
    assert_eq!(youtube.proto, Proto::Tcp);
    assert!(youtube.matches_port(443) && youtube.matches_port(5000));
    assert!(!youtube.matches_port(80));
    let hosts = youtube.hostlist.as_ref().unwrap();
    for listed in [
        "example.com",
        "sub.example.com",
        "user.net",
        "discord.media",
        "voice.discord.media",
    ] {
        assert!(hosts.contains(listed.as_bytes()), "{listed}");
    }
    assert!(!hosts.contains(b"notexample.com"));
    assert!(
        youtube
            .hostlist_exclude
            .as_ref()
            .unwrap()
            .contains(b"bad.example.com")
    );
    assert!(!youtube.lists_host(b"bad.example.com", &|_| false));
    assert!(youtube.lists_host(b"example.com", &|_| false));
    assert!(!youtube.autolist);

    // Цепочка — в порядке файла: фейк, затем разрез; у каждого свои аргументы.
    assert_eq!(youtube.actions.len(), 2);
    let (fake, split) = (&youtube.actions[0], &youtube.actions[1]);
    assert_eq!(fake.kind, ActionKind::Fake);
    assert_eq!(fake.args.blobs, vec![vec![0x16, 3, 1, 0, 1, 1]]);
    assert_eq!(fake.args.fake_ttl, None, "по умолчанию TTL как у запроса");
    assert_eq!(fake.standard.repeats, 8);
    assert_eq!(fake.standard.tcp_ts, Some(-600_000));
    assert!(fake.standard.tcp_ts_up || !fake.standard.tcp_ts_up);
    assert_eq!(fake.standard.ip_id, IpIdMode::Zero);
    assert_eq!(
        fake.standard.out_range,
        Range::Before(Limit {
            kind: LimitKind::Packets,
            value: 4
        })
    );
    assert_eq!(fake.standard.in_range, Range::Never);
    assert_eq!(
        fake.standard.payload,
        PayloadFilter::KNOWN,
        "вид нагрузки — умолчание вида воздействия"
    );
    assert_eq!(split.kind, ActionKind::Multisplit);
    assert_eq!(split.args.positions, [SplitPos::after(1)]);
    assert_eq!(split.args.overlap.len(), 681);
    // Шаблон 6 байт повторяется по кругу.
    assert_eq!(
        &split.args.overlap[..12],
        &[0x16, 3, 1, 0, 1, 1, 0x16, 3, 1, 0, 1, 1]
    );
    assert_eq!(
        split.standard.repeats, 1,
        "повторы задаются у каждого воздействия"
    );

    let games = &strategy.profiles[1];
    assert_eq!(games.proto, Proto::Udp);
    assert!(
        games.matches_port(9000) && games.matches_port(443),
        "без ключа ports — любой порт"
    );
    assert!(games.matches_address("10.1.2.3".parse().unwrap()));
    assert!(!games.matches_address("11.0.0.1".parse().unwrap()));
    let fake = &games.actions[0];
    assert_eq!(fake.args.blobs, vec![vec![7; 5]]);
    assert_eq!(fake.standard.payload, PayloadFilter::ALL);
    assert_eq!(fake.standard.out_range.to_string(), "-n3");
    assert!(!games.autolist);

    // Профиль с автолистом: флаг на месте, воздействие читается как обычно.
    let trap = &strategy.profiles[2];
    assert!(trap.autolist);
    assert_eq!(trap.actions.len(), 1);
    assert_eq!(trap.actions[0].kind, ActionKind::Fake);
    assert_eq!(
        trap.actions[0].args.blobs,
        vec![crate::tlsfake::BUILTIN.to_vec()]
    );
    assert_eq!(trap.actions[0].args.fake_ttl, None);
    assert!(trap.hostlist.is_none());
}

#[test]
fn capture_unions_ports_and_flags() {
    let base = temp_dir("capture");
    let capture = sample(&base).capture();
    let has = |ranges: &[PortRange], port: u16| ranges.iter().any(|range| range.contains(port));
    assert!(has(&capture.tcp, 443) && has(&capture.tcp, 80) && has(&capture.tcp, 20_000));
    assert!(!has(&capture.tcp, 22));
    assert!(has(&capture.udp, 443) && has(&capture.udp, 65_000));
    assert!(capture.syn, "есть предел по пакетам — нужен SYN");
    assert!(
        capture.inbound,
        "есть профиль с автолистом — нужны входящие"
    );
    // Без предела по пакетам SYN перехватывать не нужно.
    let plain = Strategy::parse(
        &format!("[[profile]]\nname = \"p\"\nproto = \"tcp\"\nports = [443]\n{FAKE}"),
        &base,
        None,
    )
    .unwrap();
    assert!(!plain.capture().syn);
    let by_data = Strategy::parse(
        "[[profile]]\nname = \"p\"\nproto = \"tcp\"\nports = [443]\n\
         [[profile.desync]]\naction = \"fake\"\nblob = \"0x00\"\nout-range = \"-d2\"\n",
        &base,
        None,
    )
    .unwrap();
    assert!(!by_data.capture().syn);
}

#[test]
fn detector_settings_and_autolist_file() {
    let base = temp_dir("detector");
    let strategy = sample(&base);
    assert_eq!(strategy.detector.fail_threshold, 2);
    assert_eq!(strategy.detector.fail_window_ms, 30_000);
    assert_eq!(strategy.detector.retrans_threshold, 3);
    assert_eq!(strategy.autolist_file, Some(base.join("lists/auto.txt")));
}

#[test]
fn lists_are_read_once_for_several_profiles() {
    let base = temp_dir("shared");
    std::fs::write(
        base.join("lists/ips.txt"),
        (0..1000)
            .map(|i| format!("10.{}.0.0/16\n", i % 256))
            .collect::<String>(),
    )
    .unwrap();
    let text = format!(
        "[[profile]]\nproto = \"udp\"\nipset = [\"ips.txt\"]\n{FAKE}\
         [[profile]]\nproto = \"udp\"\nipset = [\"ips.txt\"]\n{FAKE}\
         [[profile]]\nproto = \"udp\"\nipset = [\"ips.txt\"]\n{FAKE}"
    );
    let strategy = Strategy::parse(&text, &base, None).unwrap();
    let first = std::sync::Arc::as_ptr(strategy.profiles[0].ipset.as_ref().unwrap());
    for profile in &strategy.profiles[1..] {
        assert_eq!(
            std::sync::Arc::as_ptr(profile.ipset.as_ref().unwrap()),
            first
        );
    }
}

#[test]
fn base_directory_can_be_overridden() {
    let root = temp_dir("override");
    std::fs::create_dir_all(root.join("bundle/lists")).unwrap();
    std::fs::write(root.join("bundle/lists/h.txt"), "example.com\n").unwrap();
    std::fs::write(
        root.join("strategy.toml"),
        format!(
            "[[profile]]\nproto = \"tcp\"\nhostlist = [\"h.txt\"]\n{FAKE}[files]\nbase = \"bundle\"\n"
        ),
    )
    .unwrap();
    let strategy = Strategy::load(&root.join("strategy.toml"), None).unwrap();
    assert!(
        strategy.profiles[0]
            .hostlist
            .as_ref()
            .unwrap()
            .contains(b"example.com")
    );
}

#[test]
fn lists_come_from_the_lists_folder_of_the_settings() {
    // Листы — от папки, заданной настройками, а не от папки стратегии; автолист — тоже.
    let root = temp_dir("lists-folder");
    let (own, elsewhere) = (root.join("own"), root.join("elsewhere"));
    std::fs::create_dir_all(own.join("lists")).unwrap();
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::write(elsewhere.join("h.txt"), "example.com\n").unwrap();
    std::fs::write(own.join("lists").join("h.txt"), "other.example\n").unwrap();
    let text = format!(
        "[[profile]]\nproto = \"tcp\"\nhostlist = [\"h.txt\"]\nautolist = true\n{FAKE}\
         [detector]\nautolist = \"auto.txt\"\n"
    );
    let file = own.join("strategy.toml");
    std::fs::write(&file, &text).unwrap();
    let strategy = Strategy::load(&file, Some(&elsewhere)).unwrap();
    assert!(
        strategy.profiles[0]
            .hostlist
            .as_ref()
            .unwrap()
            .contains(b"example.com")
    );
    assert!(
        !strategy.profiles[0]
            .hostlist
            .as_ref()
            .unwrap()
            .contains(b"other.example")
    );
    assert_eq!(strategy.lists_dir, elsewhere);
    assert_eq!(strategy.autolist_file, Some(elsewhere.join("auto.txt")));
    // Без настроек — папка lists от base стратегии.
    let strategy = Strategy::load(&file, None).unwrap();
    assert!(
        strategy.profiles[0]
            .hostlist
            .as_ref()
            .unwrap()
            .contains(b"other.example")
    );
    assert_eq!(strategy.lists_dir, own.join("lists"));
    // Абсолютный путь в стратегии берётся как есть; путь Windows пишут буквальной
    // строкой в одинарных кавычках — обратные слэши в ней не escape-последовательности.
    let text = format!(
        "[[profile]]\nproto = \"tcp\"\nhostlist = ['{}']\n{FAKE}",
        elsewhere.join("h.txt").display()
    );
    let strategy = Strategy::parse(&text, &own, Some(&own)).unwrap();
    assert!(
        strategy.profiles[0]
            .hostlist
            .as_ref()
            .unwrap()
            .contains(b"example.com")
    );
}

#[test]
fn update_table_names_what_to_refresh_and_from_where() {
    let root = temp_dir("update");
    std::fs::create_dir_all(root.join("lists")).unwrap();
    std::fs::write(root.join("lists/h.txt"), "example.com\n").unwrap();
    std::fs::write(root.join("lists/ipset-all.txt"), "10.0.0.0/8\n").unwrap();
    let text = format!(
        "[[profile]]\nproto = \"tcp\"\nhostlist = [\"h.txt\"]\n{FAKE}\
         [update]\n\
         base-url = \"https://example.invalid/repo/main/\"\n\
         \"h.txt\" = \"lists/h.txt\"\n\
         \"ipset-all.txt\" = \".service/ipset-service.txt\"\n"
    );
    let strategy = Strategy::parse(&text, &root, None).unwrap();
    let urls: Vec<&str> = strategy
        .update
        .sources
        .iter()
        .map(|s| s.url.as_str())
        .collect();
    assert_eq!(
        urls,
        [
            "https://example.invalid/repo/main/lists/h.txt",
            "https://example.invalid/repo/main/.service/ipset-service.txt",
        ]
    );
    assert_eq!(strategy.update.sources[0].file, "h.txt");
    // Без таблицы обновлять нечего.
    let plain = Strategy::parse(
        &format!("[[profile]]\nproto = \"tcp\"\nports = [80]\n{FAKE}"),
        &root,
        None,
    )
    .unwrap();
    assert!(plain.update.sources.is_empty());
    // Таблица без base-url или с неверным типом — ошибка, которая называет таблицу.
    for (text, word) in [
        (
            format!(
                "[[profile]]\nproto = \"tcp\"\nports = [80]\n{FAKE}[update]\n\"h.txt\" = \"lists/h.txt\"\n"
            ),
            "base-url",
        ),
        (
            format!(
                "[[profile]]\nproto = \"tcp\"\nports = [80]\n{FAKE}[update]\nbase-url = \"x\"\n\"h.txt\" = 5\n"
            ),
            "строкой в кавычках",
        ),
    ] {
        let error = Strategy::parse(&text, &root, None)
            .err()
            .unwrap_or_default();
        assert!(
            error.contains("таблица «update»") && error.contains(word),
            "{error}"
        );
    }
}

#[test]
// Строки без аргументов лежат в одном списке со строками, собранными из FAKE.
#[allow(clippy::useless_format)]
fn errors_name_the_profile_and_the_key() {
    let base = temp_dir("errors");
    let cases = [
        (
            "[[profile]]\nname = \"x\"\nproto = \"icmp\"\n".to_owned(),
            "профиль «x»: не задан «proto»",
        ),
        (
            "[[profile]]\nname = \"x\"\nproto = \"tcp\"\nports = [\"http\"]\n".to_owned(),
            "не разобрать порт «http»",
        ),
        (
            "[[profile]]\nname = \"x\"\nproto = \"udp\"\nl7 = [\"smtp\"]\n".to_owned(),
            "неизвестный протокол «smtp»",
        ),
        (
            "[[profile]]\nname = \"x\"\nproto = \"tcp\"\nhostlist = [\"none.txt\"]\n".to_owned(),
            "не удалось прочитать хостлист",
        ),
        (
            "[[profile]]\nname = \"x\"\nproto = \"tcp\"\n[[profile.desync]]\naction = \"rst\"\n".to_owned(),
            "профиль «x»: воздействие 1: неизвестное воздействие «rst»",
        ),
        (
            format!("[[profile]]\nname = \"x\"\nproto = \"tcp\"\n[[profile.desync]]\naction = \"fake\"\nblob = \"0x00\"\nrepeats = \"8\"\n"),
            "ключ «repeats»: ожидается целое число",
        ),
        (
            format!("[[profile]]\nname = \"x\"\nproto = \"tcp\"\n[[profile.desync]]\naction = \"fake\"\nblob = \"0x00\"\nout-range = \"soon\"\n"),
            "не разобрать предел «soon»",
        ),
        (
            "[[profile]]\nname = \"x\"\nproto = \"tcp\"\n".to_owned(),
            "нет ни одного воздействия",
        ),
        (
            "name = \"empty\"\n".to_owned(),
            "нет ни одного профиля",
        ),
        (
            format!("[detector]\nfail-threshold = 0\n[[profile]]\nproto = \"tcp\"\n{FAKE}"),
            "пороги детектора",
        ),
        // Ключ другого вида воздействия и просто неизвестный ключ.
        (
            "[[profile]]\nname = \"x\"\nproto = \"tcp\"\n[[profile.desync]]\naction = \"fake\"\nblob = \"0x00\"\nseqovl = 4\n".to_owned(),
            "аргумент «seqovl» не относится к воздействию «fake»",
        ),
        (
            "[[profile]]\nname = \"x\"\nproto = \"tcp\"\n[[profile.desync]]\naction = \"fake\"\nblob = \"0x00\"\nblobb = 1\n".to_owned(),
            "неизвестный ключ «blobb»",
        ),
        (
            "[[profile]]\nname = \"x\"\nproto = \"tcp\"\nport = [443]\n[[profile.desync]]\naction = \"fake\"\nblob = \"0x00\"\n".to_owned(),
            "профиль «x»: неизвестный ключ «port»",
        ),
        (
            "[[profile]]\nname = \"x\"\nproto = \"udp\"\n[[profile.desync]]\naction = \"multisplit\"\n".to_owned(),
            "«multisplit» работает только с TCP, а профиль — udp",
        ),
        (
            "[[profile]]\nname = \"x\"\nproto = \"tcp\"\n[[profile.desync]]\naction = \"udplen\"\n".to_owned(),
            "«udplen» работает только с UDP, а профиль — tcp",
        ),
        (
            "[[profile]]\nname = \"x\"\nproto = \"tcp\"\n[[profile.desync]]\naction = \"fake\"\n".to_owned(),
            "нужно «blob» — заготовка фейка",
        ),
        (
            format!("[[profile]]\nname = \"x\"\nproto = \"tcp\"\n{FAKE}dir = \"in\"\n"),
            "направление «in» не поддерживается",
        ),
        (
            format!("[[profile]]\nname = \"x\"\nproto = \"tcp\"\n[[profile.desync]]\naction = \"fake\"\nblob = \"0x00\"\npayload = \"tls\"\n"),
            "неизвестный вид нагрузки в «payload»",
        ),
        (
            format!("[[profile]]\nname = \"x\"\nproto = \"tcp\"\n[[profile.desync]]\naction = \"fake\"\nblob = \"0x00\"\nip-id = \"random\"\n"),
            "неизвестный режим ip_id «random»",
        ),
        (
            format!("[[profile]]\nname = \"x\"\nproto = \"tcp\"\n[[profile.desync]]\naction = \"fake\"\nblob = \"0x00\"\nout-range = \"n4\"\n"),
            "не разобрать предел «n4»",
        ),
    ];
    for (text, expected) in cases {
        let error = Strategy::parse(&text, &base, None).unwrap_err();
        assert!(error.contains(expected), "{text:?} → {error}");
    }
}

#[test]
fn the_old_format_is_named_as_such() {
    let base = temp_dir("old");
    let old = "[[profile]]\nname = \"x\"\nproto = \"tcp\"\n[profile.desync]\nmode = [\"fake\"]\n";
    let error = Strategy::parse(old, &base, None).unwrap_err();
    assert!(
        error.contains("формат стратегий 1.10.4") && error.contains("[[profile.desync]]"),
        "{error}"
    );
}

#[test]
fn fooling_shifts_are_signed_and_per_action() {
    let base = temp_dir("fooling");
    let text = "\nname = \"дурение\"\n[[profile]]\nname = \"a\"\nproto = \"tcp\"\n\
        [[profile.desync]]\naction = \"fake\"\nblob = \"0x00\"\n\
        tcp-ts = -600000\ntcp-seq = -10000\ntcp-ack = -66000\ntcp-md5 = true\ntcp-ts-up = true\n\
        [[profile.desync]]\naction = \"multidisorder\"\ntcp-seq = 10000000\ntcp-ack = 0\n";
    let actions = &Strategy::parse(text, &base, None).unwrap().profiles[0].actions;
    let standard = &actions[0].standard;
    assert_eq!(standard.tcp_ts, Some(-600_000));
    assert_eq!(standard.tcp_seq, Some(-10_000));
    assert_eq!(standard.tcp_ack, Some(-66_000));
    assert!(standard.tcp_md5 && standard.tcp_ts_up);
    // Сдвиг бывает нулевым и положительным — и задаётся у каждого воздействия свой.
    let next = &actions[1].standard;
    assert_eq!((next.tcp_seq, next.tcp_ack), (Some(10_000_000), Some(0)));
    assert_eq!(next.tcp_ts, None);
    assert!(!next.tcp_md5 && !next.tcp_ts_up);
    assert!(
        describe(&Strategy::parse(text, &base, None).unwrap().profiles[0]).contains(
            "дурение по таймштампу -600000, по номеру (номер -10000, подтверждение -66000), \
             с поднятым таймштампом, подписью MD5"
        )
    );
    // Отрицательный сдвиг и большой повтор — ошибки с подсказкой.
    for (bad, expected) in [
        (
            "[[profile]]\nproto = \"tcp\"\n[[profile.desync]]\naction = \"fake\"\nblob = \"0x00\"\ntcp-ts = \"x\"\n".to_owned(),
            "целое число",
        ),
        (
            "[[profile]]\nproto = \"tcp\"\n[[profile.desync]]\naction = \"fake\"\nblob = \"0x00\"\nrepeats = 300\n".to_owned(),
            "больше 255",
        ),
    ] {
        let error = Strategy::parse(&bad, &base, None).unwrap_err();
        assert!(error.contains(expected), "{bad:?} → {error}");
    }
}

#[test]
fn split_modes_markers_and_hex_patterns() {
    let base = temp_dir("modes");
    std::fs::write(base.join("lists/hosts.txt"), "example.com\n").unwrap();
    let text = "\nname = \"режимы\"\n[[profile]]\nname = \"a\"\nproto = \"tcp\"\nhostlist = [\"hosts.txt\"]\n\
        [[profile.desync]]\naction = \"multidisorder\"\nsplit-pos = [1, \"midsld\", \"sniext+1\"]\n";
    let strategy = Strategy::parse(text, &base, None).unwrap();
    let action = &strategy.profiles[0].actions[0];
    assert_eq!(action.kind, ActionKind::Multidisorder);
    // Позиции — в порядке задания: число и маркеры в одном списке.
    assert_eq!(
        action.args.positions,
        [
            SplitPos::after(1),
            SplitPos::at(Marker::MidSld),
            SplitPos {
                marker: Some(Marker::SniExt),
                offset: 1
            },
        ]
    );
    assert!(
        describe(&strategy.profiles[0]).contains("разрез в обратном порядке 1,midsld,sniext+1"),
        "{}",
        describe(&strategy.profiles[0])
    );

    // Шаблон фейков fakedsplit — hex-значением; nofake снимает фейки.
    let forged = text.replace("multidisorder", "fakedsplit")
        + "fakedsplit-pattern = \"0x00ff\"\nnofake = [1, 4]\nrepeats = 5\n";
    let strategy = Strategy::parse(&forged, &base, None).unwrap();
    let action = &strategy.profiles[0].actions[0];
    assert_eq!(action.args.fakedsplit_pattern, [0x00, 0xff]);
    assert_eq!(action.args.nofake, [true, false, false, true]);
    assert_eq!(action.standard.repeats, 5);
    assert!(
        describe(&strategy.profiles[0])
            .contains("разрез с фейками 1,midsld,sniext+1, без фейка 1,4 ×5"),
        "{}",
        describe(&strategy.profiles[0])
    );

    // Шаблон перекрытия тоже можно задать hex-значением.
    let overlapped = format!("{text}seqovl = 4\nseqovl-pattern = \"0x0102\"\n");
    // В multidisorder перекрытие по маркеру движок не поддерживает.
    assert!(Strategy::parse(&overlapped, &base, None).is_err());
    let plain = overlapped.replace("multidisorder", "multisplit");
    let action = &Strategy::parse(&plain, &base, None).unwrap().profiles[0].actions[0];
    assert_eq!(action.args.overlap, [1, 2, 1, 2]);

    // Без позиций разрез режет после второго байта — умолчание zapret2.
    let bare = format!(
        "[[profile]]\nproto = \"tcp\"\n[[profile.desync]]\naction = \"{k}\"\n",
        k = "multisplit"
    );
    let action = &Strategy::parse(&bare, &base, None).unwrap().profiles[0].actions[0];
    assert_eq!(action.args.positions, [SplitPos::after(2)]);
    // Список позиций можно записать одной строкой.
    let inline = bare.replace(
        "action = \"multisplit\"",
        "action = \"multisplit\"\nsplit-pos = \"1,midsld-1\"",
    );
    let action = &Strategy::parse(&inline, &base, None).unwrap().profiles[0].actions[0];
    assert_eq!(action.args.positions.len(), 2);

    // Ошибки называют причину.
    let cases = [
        (
            text.replace("\"multidisorder\"", "\"fakeddisorder\""),
            "неизвестное воздействие «fakeddisorder»",
        ),
        (
            text.replace(
                "split-pos = [1, \"midsld\", \"sniext+1\"]",
                "split-pos = [\"nosuch+1\"]",
            ),
            "не разобрать позицию разреза «nosuch+1»: число или маркер (method, host",
        ),
        (
            text.replace(
                "split-pos = [1, \"midsld\", \"sniext+1\"]",
                "split-pos = [-1]",
            ),
            "не разобрать позицию разреза «-1»",
        ),
        (
            forged.replace("\"0x00ff\"", "\"0x0\""),
            "шаблон fakedsplit: не разобрать hex «0x0»",
        ),
        (
            forged.replace("\"0x00ff\"", "\"0xzz\""),
            "шаблон fakedsplit: не разобрать hex «0xzz»",
        ),
        (
            forged.replace("nofake = [1, 4]", "nofake = [5]"),
            "nofake 5 вне диапазона 1..=4",
        ),
        (
            text.replace(
                "action = \"multidisorder\"",
                "action = \"multidisorder\"\nseqovl = 4\n",
            ),
            "не поддерживает",
        ),
    ];
    for (bad, expected) in cases {
        let error = Strategy::parse(&bad, &base, None).unwrap_err();
        assert!(error.contains(expected), "{bad:?} → {error}");
    }
}

#[test]
fn syndata_and_hostfakesplit_are_read() {
    let base = temp_dir("syndata");
    std::fs::write(base.join("lists/hosts.txt"), "example.com\n").unwrap();
    std::fs::write(base.join("lists/ips.txt"), "10.0.0.0/8\n").unwrap();
    std::fs::write(base.join("bin/syn.bin"), [9u8; 20]).unwrap();
    let text = r#"
name = "syn"
[[profile]]
name = "syn"
proto = "tcp"
ipset = ["ips.txt"]
[[profile.desync]]
action = "syndata"
fake-syndata = "0x0102"

[[profile.desync]]
action = "multidisorder"

[[profile]]
name = "forged"
proto = "tcp"
hostlist = ["hosts.txt"]
[[profile.desync]]
action = "fake"
blob = "0x00"
[[profile.desync]]
action = "hostfakesplit"
hostfakesplit-host = "www.google.com"
midhost = "midsld-1"

[[profile]]
name = "from-file"
proto = "tcp"
ipset = ["ips.txt"]
[[profile.desync]]
action = "syndata"
fake-syndata = "bin/syn.bin"
"#;
    let strategy = Strategy::parse(text, &base, None).unwrap();
    let syn = &strategy.profiles[0];
    assert_eq!(syn.actions.len(), 2);
    assert_eq!(syn.actions[0].kind, ActionKind::Syndata);
    assert_eq!(syn.actions[0].args.syndata, [1, 2]);
    // У syndata нет своего фильтра нагрузки: ему нужен пустой SYN.
    assert_eq!(syn.actions[0].standard.payload, PayloadFilter::ALL);
    assert_eq!(syn.actions[1].kind, ActionKind::Multidisorder);
    assert!(
        describe(syn).contains("SYN с данными 2 байт; разрез в обратном порядке 2"),
        "{}",
        describe(syn)
    );
    let forged = &strategy.profiles[1];
    assert_eq!(forged.actions.len(), 2);
    assert_eq!(forged.actions[0].kind, ActionKind::Fake);
    assert_eq!(forged.actions[1].kind, ActionKind::Hostfakesplit);
    assert_eq!(
        forged.actions[1].args.host.as_deref(),
        Some("www.google.com")
    );
    assert_eq!(
        forged.actions[1].args.midhost,
        Some(SplitPos {
            marker: Some(Marker::MidSld),
            offset: -1
        })
    );
    assert!(
        describe(forged).contains("разрез по имени хоста (www.google.com), имя режется в midsld-1"),
        "{}",
        describe(forged)
    );
    // Данные SYN из файла.
    assert_eq!(strategy.profiles[2].actions[0].kind, ActionKind::Syndata);
    assert_eq!(strategy.profiles[2].actions[0].args.syndata, [9u8; 20]);
    // Имя без значения — ошибка; неизвестный вид — ошибка с подсказкой.
    let bad = text.replace("www.google.com", "");
    assert!(
        Strategy::parse(&bad, &base, None)
            .unwrap_err()
            .contains("чужое имя хоста")
    );
    let bad = text.replace("\"syndata\"", "\"synack\"");
    assert!(
        Strategy::parse(&bad, &base, None)
            .unwrap_err()
            .contains("неизвестное воздействие «synack»")
    );
    let bad = text.replace("midhost = \"midsld-1\"", "midhost = \"sld+\"\n");
    assert!(
        Strategy::parse(&bad, &base, None)
            .unwrap_err()
            .contains("не разобрать midhost «sld+»")
    );
}

#[test]
fn fake_specs_and_tls_mods_are_read() {
    let base = temp_dir("tlsmod");
    std::fs::write(base.join("lists/hosts.txt"), "example.com\n").unwrap();
    let text = r#"
name = "фейки"
[[profile]]
name = "a"
proto = "tcp"
hostlist = ["hosts.txt"]
[[profile.desync]]
action = "fake"
blob = ["0x00000000", "!"]
tls-mod = "rnd,dupsid,sni=www.google.com"
[[profile.desync]]
action = "fake"
blob = "0x0102"
fake-ttl = 0
fake-len = 4
"#;
    let strategy = Strategy::parse(text, &base, None).unwrap();
    let first = &strategy.profiles[0].actions[0];
    assert_eq!(first.args.blobs.len(), 2);
    assert_eq!(first.args.blobs[0], [0, 0, 0, 0]);
    // Встроенный фейк с новым именем: «www.microsoft.com» (17) → «www.google.com» (14).
    // Все поля длины следуют за именем — так делает tls_mod zapret2 (снимок ALT: `16 03 01 02 a0`).
    let fake = &first.args.blobs[1];
    assert_eq!(fake.len(), crate::tlsfake::BUILTIN.len() - 3);
    assert_eq!(fake[..3], crate::tlsfake::BUILTIN[..3]);
    assert_eq!(&fake[3..5], &[0x02, 0xa0], "длина записи: 672 = 677 − 5");
    assert_eq!(fake[5], 1, "рукопожатие");
    assert_eq!(
        crate::packet::tls::client_hello_sni(fake).unwrap(),
        b"www.google.com"
    );
    assert_eq!(
        first.args.tls_mod,
        TlsFakeMod {
            rnd: true,
            dup_sid: true
        }
    );
    // Второе воздействие цепочки — со своими аргументами.
    let second = &strategy.profiles[0].actions[1];
    assert_eq!(second.args.blobs.len(), 1);
    assert_eq!(second.args.blobs, [[1, 2]]);
    assert_eq!(second.args.fake_ttl, None, "0 — как у запроса");
    assert_eq!(second.args.fake_len, 4);
    // Неизвестная правка, sni без имени, sni на не ClientHello, пустое имя.
    let cases = [
        (
            text.replace("\"rnd,dupsid", "\"padencap,dupsid"),
            "неизвестная правка фейка «padencap»",
        ),
        (
            text.replace("blob = [\"0x00000000\", \"!\"]\n", ""),
            "нужно «blob» — заготовка фейка",
        ),
        (
            text.replace(
                "blob = [\"0x00000000\", \"!\"]",
                "blob = [\"!\", \"0x00000000\"]",
            ),
            "не ClientHello с именем",
        ),
        (
            text.replace("sni=www.google.com", "sni="),
            "имя хоста из 1..=63",
        ),
        (
            text.replace("tls-mod = \"rnd", "tls-mod = \"sni"),
            "sni в tls-mod требует имени",
        ),
    ];
    for (bad, expected) in cases {
        let error = Strategy::parse(&bad, &base, None).unwrap_err();
        assert!(error.contains(expected), "{bad:?} → {error}");
    }
}

#[test]
fn l3_and_inline_exclude_domains_are_read() {
    let base = temp_dir("l3");
    std::fs::write(base.join("lists/ips.txt"), "10.0.0.0/8\n").unwrap();
    std::fs::write(base.join("lists/exclude.txt"), "bad.example.com\n").unwrap();
    let text = format!(
        r#"
name = "отбор"
[[profile]]
name = "v4"
proto = "tcp"
ports = [80, 443]
l3 = "ipv4"
ipset = ["ips.txt"]
hostlist-exclude = ["exclude.txt"]
hostlist-exclude-domains = ["fonts.googleapis.com", "fonts.gstatic.com"]
{FAKE}
[[profile]]
name = "any"
proto = "tcp"
{FAKE}"#
    );
    let strategy = Strategy::parse(&text, &base, None).unwrap();
    let v4 = &strategy.profiles[0];
    assert_eq!(v4.l3, Some(L3::Ipv4));
    assert!(v4.matches_l3("10.0.0.1".parse().unwrap()));
    assert!(!v4.matches_l3("2a00:1450:4001:1b::200e".parse().unwrap()));
    // Домены прямо в стратегии попадают в тот же лист исключений, что и файл.
    let exclude = v4.hostlist_exclude.as_ref().unwrap();
    assert!(exclude.contains(b"fonts.googleapis.com"));
    assert!(exclude.contains(b"fonts.gstatic.com"));
    assert!(exclude.contains(b"bad.example.com"));
    assert!(describe(v4).contains("только ipv4"));
    assert_eq!(strategy.profiles[1].l3, None);
    assert!(strategy.profiles[1].matches_l3("::1".parse().unwrap()));
    let bad = Strategy::parse(&text.replace("\"ipv4\"", "\"ipx\""), &base, None).unwrap_err();
    assert!(
        bad.contains("неизвестная версия «ipx» в «l3»: ipv4 или ipv6"),
        "{bad}"
    );
}

#[test]
fn payload_filters_and_ranges_are_read_per_action() {
    let base = temp_dir("payload");
    let text = r#"
[[profile]]
name = "quic"
proto = "udp"
ports = [443]
[[profile.desync]]
action = "fake"
blob = "0x00"
repeats = 6
payload = "quic_initial"
[[profile.desync]]
action = "fake"
blob = "0x00"
payload = ["discord_ip_discovery", "stun"]
in-range = "-s1"
out-range = "a"
[[profile.desync]]
action = "send"
[[profile.desync]]
action = "udplen"
increment = -8
min = 100
max = 1200
pattern = "0xff"
out-range = "-n5"
[[profile.desync]]
action = "quic-upgrade"

[[profile]]
name = "tcp"
proto = "tcp"
ports = [443]
[[profile.desync]]
action = "wssize-compensate"
[[profile.desync]]
action = "wssize"
wsize = 1
scale = 1
"#;
    let profiles = &Strategy::parse(text, &base, None).unwrap().profiles;
    let actions = &profiles[0].actions;
    assert_eq!(actions.len(), 5);
    assert_eq!(
        actions[0].standard.payload.names(),
        ["quic_initial"],
        "свой фильтр у каждого воздействия"
    );
    assert_eq!(
        actions[1].standard.payload.names(),
        ["discord_ip_discovery", "stun"]
    );
    assert_eq!(actions[1].standard.in_range.to_string(), "-s1");
    assert_eq!(actions[1].standard.out_range, Range::Always);
    // Виды без своего фильтра берут всё, что пропустил профиль; `udplen`
    // фильтр имеет — по умолчанию известные виды.
    for at in [2, 4] {
        assert_eq!(actions[at].standard.payload, PayloadFilter::ALL, "{at}");
    }
    assert_eq!(actions[3].standard.payload, PayloadFilter::KNOWN);
    // Копия `send` без своего `ip-id` сохраняет номер оригинала, как в zapret2.
    assert_eq!(actions[2].standard.ip_id, IpIdMode::Keep);
    assert_eq!(actions[4].standard.ip_id, IpIdMode::Seq);
    let udplen = &actions[3];
    assert_eq!(
        (udplen.args.increment, udplen.args.min, udplen.args.max),
        (-8, 100, 1200)
    );
    assert_eq!(udplen.args.pattern, [0xFF]);
    assert_eq!(udplen.standard.out_range.to_string(), "-n5");
    assert_eq!(actions[4].kind, ActionKind::QuicUpgrade);
    assert_eq!(actions[0].standard.repeats, 6);
    let tcp = &profiles[1].actions;
    assert_eq!(tcp[0].kind, ActionKind::WssizeCompensate);
    assert_eq!(tcp[1].standard.repeats, 1);
    assert_eq!((tcp[1].args.wsize, tcp[1].args.scale), (Some(1), Some(1)));
    // `known` — всё, кроме «неизвестно» и пустых пакетов.
    let known = Strategy::parse(
                    "[[profile]]\nproto = \"udp\"\n[[profile.desync]]\naction = \"fake\"\nblob = \"0x00\"\npayload = \"known\"\n",
        &base,
        None,
    )
    .unwrap();
    assert_eq!(
        known.profiles[0].actions[0].standard.payload,
        PayloadFilter::KNOWN
    );
    // Предел по байтам — SYN перехватывать не нужно, по пакетам — нужно.
    let capture = Strategy::parse(
                    "[[profile]]\nproto = \"udp\"\n[[profile.desync]]\naction = \"fake\"\nblob = \"0x00\"\nout-range = \"-n3\"\n",
        &base,
        None,
    )
    .unwrap()
    .capture();
    assert!(capture.syn);
}

// --- Перечитывание листов ------------------------------------------------------

/// Имена файлов листов в том порядке, как их перечисляет стратегия.
fn watched(strategy: &Strategy) -> Vec<String> {
    strategy
        .list_files()
        .iter()
        .map(|path| {
            path.file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned()
        })
        .collect()
}

#[test]
fn lists_are_reread_from_changed_files() {
    let base = temp_dir("reload");
    let strategy = sample(&base);
    // Читаются все файлы листов стратегии, каждый по одному разу.
    assert_eq!(
        watched(&strategy),
        ["hosts.txt", "hosts-user.txt", "exclude.txt", "ips.txt"]
    );
    assert_eq!(
        strategy.profiles[0].sources.hostlist.inline,
        ["discord.media"]
    );

    // Правка пользовательского листа при работающем движке.
    let edited = base.join("lists/hosts-user.txt");
    std::fs::write(&edited, "user.net\nadded.org\n").unwrap();
    let fresh = strategy.reload_lists().unwrap();
    let hosts = fresh.profiles[0].hostlist.as_ref().unwrap();
    assert!(hosts.contains(b"added.org"));
    assert!(
        hosts.contains(b"discord.media"),
        "домены из стратегии на месте"
    );
    // Прежняя версия не задета: потоки, уже выбравшие профиль, доживают с ней.
    assert!(
        !strategy.profiles[0]
            .hostlist
            .as_ref()
            .unwrap()
            .contains(b"added.org")
    );
    // Всё, кроме списков, — то же.
    assert_eq!(fresh.name, strategy.name);
    assert_eq!(fresh.profiles.len(), strategy.profiles.len());
    assert_eq!(
        fresh.profiles[0].actions.len(),
        strategy.profiles[0].actions.len()
    );
    assert_eq!(fresh.profiles[0].sources, strategy.profiles[0].sources);
    assert_eq!(fresh.detector, strategy.detector);
    assert_eq!(fresh.autolist_file, strategy.autolist_file);
    assert_eq!(fresh.update, strategy.update);

    // Журнал называет каждый список, в который входит изменившийся файл.
    assert_eq!(
        strategy.list_changes(&fresh, std::slice::from_ref(&edited)),
        ["профиль «youtube», хостлист: 3 -> 4 записей"]
    );
    // Файл, которого нет ни в одном списке, ничего не описывает.
    assert!(
        strategy
            .list_changes(&fresh, &[base.join("lists/other.txt")])
            .is_empty()
    );

    // Файл, который не читается, не ставится: ошибка называет профиль и файл.
    std::fs::remove_file(&edited).unwrap();
    let error = strategy.reload_lists().unwrap_err();
    assert!(
        error.starts_with("профиль «youtube»: не удалось прочитать хостлист"),
        "{error}"
    );
    assert!(error.contains("hosts-user.txt"), "{error}");
}

#[test]
fn lists_without_files_stay_as_they_are() {
    let base = temp_dir("reload-inline");
    let text = r#"
[[profile]]
name = "строки стратегии"
proto = "tcp"
hostlist-domains = ["discord.media"]

[[profile.desync]]
action = "fake"
blob = ["!"]
"#;
    let strategy = Strategy::parse(text, &base, None).unwrap();
    assert!(strategy.list_files().is_empty());
    let fresh = strategy.reload_lists().unwrap();
    let (before, after) = (
        strategy.profiles[0].hostlist.as_ref().unwrap(),
        fresh.profiles[0].hostlist.as_ref().unwrap(),
    );
    assert!(Arc::ptr_eq(before, after));
    assert!(after.contains(b"discord.media"));
}

#[test]
fn command_line_lists_are_reread_too() {
    let base = temp_dir("reload-command-line");
    let path = base.join("hosts.txt");
    std::fs::write(&path, "example.com\n").unwrap();
    let from_keys = || {
        Strategy::from_options(
            "ключи запуска",
            Some(HostList::from_text("example.com\n")),
            None,
            vec![PortRange::single(443)],
            false,
            Vec::new(),
            vec![Action::new(ActionKind::Fake)],
        )
    };
    let strategy = from_keys().with_list_files(vec![path.clone()], Vec::new());
    assert_eq!(strategy.list_files(), std::slice::from_ref(&path));

    std::fs::write(&path, "other.net\n").unwrap();
    let fresh = strategy.reload_lists().unwrap();
    let hosts = fresh.profiles[0].hostlist.as_ref().unwrap();
    assert!(hosts.contains(b"other.net"));
    assert!(!hosts.contains(b"example.com"));

    // Без запомненных файлов перечитывать нечего: список остаётся.
    let plain = from_keys();
    assert!(plain.list_files().is_empty());
    let fresh = plain.reload_lists().unwrap();
    assert!(
        fresh.profiles[0]
            .hostlist
            .as_ref()
            .unwrap()
            .contains(b"example.com")
    );
}
