use super::*;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rabz-strategy-{}-{}", std::process::id(), name));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("lists")).unwrap();
    std::fs::create_dir_all(dir.join("bin")).unwrap();
    dir
}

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

[profile.desync]
mode = ["fake", "multisplit"]
repeats = 8
fake-tls = ["bin/tls.bin"]
fooling = ["ts"]
ip-id = "zero"
split-pos = [1]
seqovl = 681
seqovl-pattern = "bin/tls.bin"
cutoff = "n4"

[[profile]]
name = "games"
proto = "udp"
ipset = ["ips.txt"]
autolist = false

[profile.desync]
mode = ["fake"]
fake-unknown-udp = ["bin/udp.bin"]
any-protocol = true
cutoff = "n3"

[[profile]]
name = "trap"
proto = "tcp"
ports = [80, 443]
autolist = true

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
fn profiles_are_read_with_lists_and_desync() {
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
    let desync = &youtube.desync;
    assert!(desync.fake && desync.split && !desync.any_protocol && !desync.autolist);
    assert_eq!(desync.fake_repeats, 8);
    assert_eq!(desync.fake_ttl, None, "по умолчанию TTL как у запроса");
    assert_eq!(desync.fake_tls, vec![vec![0x16, 3, 1, 0, 1, 1]]);
    assert!(
        desync.fake_blobs.is_empty(),
        "список из командной строки не затронут"
    );
    assert!(desync.fooling_ts);
    assert_eq!(desync.ip_id, IpIdMode::Zero);
    assert_eq!(desync.split_positions, [1]);
    assert_eq!(desync.split_overlap.len(), 681);
    // Шаблон 6 байт повторяется по кругу.
    assert_eq!(
        &desync.split_overlap[..12],
        &[0x16, 3, 1, 0, 1, 1, 0x16, 3, 1, 0, 1, 1]
    );
    assert_eq!(
        desync.cutoff,
        Some(Cutoff {
            kind: CutoffKind::Packets,
            value: 4
        })
    );

    let games = &strategy.profiles[1];
    assert_eq!(games.proto, Proto::Udp);
    assert!(
        games.matches_port(9000) && games.matches_port(443),
        "без ключа ports — любой порт"
    );
    assert!(games.matches_address("10.1.2.3".parse().unwrap()));
    assert!(!games.matches_address("11.0.0.1".parse().unwrap()));
    assert!(games.desync.any_protocol);
    assert_eq!(games.desync.fake_unknown_udp, vec![vec![7; 5]]);
    assert_eq!(games.cutoff_of(), "n3");

    // Профиль без раздела desync: умолчания zapret.
    let trap = &strategy.profiles[2];
    assert!(trap.desync.autolist);
    assert!(trap.desync.fake && !trap.desync.split);
    assert_eq!(trap.desync.fake_repeats, 1);
    assert_eq!(trap.desync.fake_ttl, None);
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
    let text = r#"
[[profile]]
proto = "udp"
ipset = ["ips.txt"]
[[profile]]
proto = "udp"
ipset = ["ips.txt"]
[[profile]]
proto = "udp"
ipset = ["ips.txt"]
"#;
    let strategy = Strategy::parse(text, &base, None).unwrap();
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
        "[[profile]]\nproto = \"tcp\"\nhostlist = [\"h.txt\"]\n[files]\nbase = \"bundle\"\n",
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
    let text = "[[profile]]\nproto = \"tcp\"\nhostlist = [\"h.txt\"]\nautolist = true\n\
                [detector]\nautolist = \"auto.txt\"\n";
    let file = own.join("strategy.toml");
    std::fs::write(&file, text).unwrap();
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
        "[[profile]]\nproto = \"tcp\"\nhostlist = ['{}']\n",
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
    let text = "[[profile]]\nproto = \"tcp\"\nhostlist = [\"h.txt\"]\n\
                [update]\n\
                base-url = \"https://example.invalid/repo/main/\"\n\
                \"h.txt\" = \"lists/h.txt\"\n\
                \"ipset-all.txt\" = \".service/ipset-service.txt\"\n";
    let strategy = Strategy::parse(text, &root, None).unwrap();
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
    let plain =
        Strategy::parse("[[profile]]\nproto = \"tcp\"\nports = [80]\n", &root, None).unwrap();
    assert!(plain.update.sources.is_empty());
    // Таблица без base-url или с неверным типом — ошибка, которая называет таблицу.
    for (text, word) in [
        (
            "[[profile]]\nproto = \"tcp\"\nports = [80]\n[update]\n\"h.txt\" = \"lists/h.txt\"\n",
            "base-url",
        ),
        (
            "[[profile]]\nproto = \"tcp\"\nports = [80]\n[update]\nbase-url = \"x\"\n\"h.txt\" = 5\n",
            "строкой в кавычках",
        ),
    ] {
        let error = Strategy::parse(text, &root, None).err().unwrap_or_default();
        assert!(
            error.contains("таблица «update»") && error.contains(word),
            "{error}"
        );
    }
}

#[test]
fn errors_name_the_profile_and_the_key() {
    let base = temp_dir("errors");
    let cases = [
        (
            "[[profile]]\nname = \"x\"\nproto = \"icmp\"\n",
            "профиль «x»: не задан «proto»",
        ),
        (
            "[[profile]]\nname = \"x\"\nproto = \"tcp\"\nports = [\"http\"]\n",
            "не разобрать порт «http»",
        ),
        (
            "[[profile]]\nname = \"x\"\nproto = \"udp\"\nl7 = [\"smtp\"]\n",
            "неизвестный протокол «smtp»",
        ),
        (
            "[[profile]]\nname = \"x\"\nproto = \"tcp\"\nhostlist = [\"none.txt\"]\n",
            "не удалось прочитать хостлист",
        ),
        (
            "[[profile]]\nname = \"x\"\nproto = \"tcp\"\n[profile.desync]\nmode = [\"fake\", \"rst\"]\n",
            "неизвестное воздействие «rst»",
        ),
        (
            "[[profile]]\nname = \"x\"\nproto = \"tcp\"\n[profile.desync]\nrepeats = \"8\"\n",
            "ключ «repeats»: ожидается целое число",
        ),
        (
            "[[profile]]\nname = \"x\"\nproto = \"tcp\"\n[profile.desync]\ncutoff = \"soon\"\n",
            "не разобрать предел «soon»",
        ),
        ("name = \"empty\"\n", "нет ни одного профиля"),
        (
            "[detector]\nfail-threshold = 0\n[[profile]]\nproto = \"tcp\"\n",
            "пороги детектора",
        ),
    ];
    for (text, expected) in cases {
        let error = Strategy::parse(text, &base, None).unwrap_err();
        assert!(error.contains(expected), "{text:?} → {error}");
    }
}

impl Profile {
    fn cutoff_of(&self) -> &'static str {
        match self.desync.cutoff {
            Some(Cutoff {
                kind: CutoffKind::Packets,
                value: 3,
            }) => "n3",
            _ => "other",
        }
    }
}

#[test]
fn fooling_is_a_list_and_shifts_are_signed() {
    let base = temp_dir("fooling");
    std::fs::write(base.join("lists/hosts.txt"), "example.com\n").unwrap();
    let text = "\nname = \"дурение\"\n[[profile]]\nname = \"a\"\nproto = \"tcp\"\nhostlist = [\"hosts.txt\"]\n\
        [profile.desync]\nfooling = [\"ts\", \"badseq\", \"md5sig\"]\nbadseq-increment = 10000000\n";
    let d = &Strategy::parse(text, &base, None).unwrap().profiles[0].desync;
    assert!(d.fooling_ts && d.fooling_badseq && d.fooling_md5sig);
    assert_eq!(d.badseq_increment, 10_000_000);
    // Подтверждение не задано — умолчание zapret.
    assert_eq!(d.badack_increment, -66_000);
    // Сдвиг бывает и отрицательным, и нулевым.
    let negative = text.replace("10000000", "-10000") + "badack-increment = 0\n";
    let d = &Strategy::parse(&negative, &base, None).unwrap().profiles[0].desync;
    assert_eq!((d.badseq_increment, d.badack_increment), (-10_000, 0));
    // Неизвестное дурение — ошибка с подсказкой; только badseq, без ts.
    let unknown = text.replace("\"md5sig\"", "\"datanoack\"");
    let error = Strategy::parse(&unknown, &base, None).unwrap_err();
    assert!(error.contains("неизвестное дурение «datanoack»: есть ts, badseq и md5sig"));
    let only =
        "[[profile]]\nname = \"x\"\nproto = \"tcp\"\n[profile.desync]\nfooling = \"badseq\"\n";
    let d = &Strategy::parse(only, &base, None).unwrap().profiles[0].desync;
    assert!(d.fooling_badseq && !d.fooling_ts && !d.fooling_md5sig);
}

#[test]
fn split_modes_markers_and_hex_patterns() {
    let base = temp_dir("modes");
    std::fs::write(base.join("lists/hosts.txt"), "example.com\n").unwrap();
    let text = "\nname = \"режимы\"\n[[profile]]\nname = \"a\"\nproto = \"tcp\"\nhostlist = [\"hosts.txt\"]\n\
        [profile.desync]\nmode = [\"fake\", \"multidisorder\"]\nsplit-pos = [1, \"midsld\", \"sniext+1\"]\n\
        fakedsplit-pattern = \"0x00ff\"\n";
    let strategy = Strategy::parse(text, &base, None).unwrap();
    let d = &strategy.profiles[0].desync;
    assert!(d.fake && d.split && d.disorder && !d.fakedsplit);
    assert_eq!(d.split_positions, [1]);
    assert_eq!(
        d.split_markers,
        [
            SplitPos::at(Marker::MidSld),
            SplitPos {
                marker: Marker::SniExt,
                offset: 1
            },
        ]
    );
    assert_eq!(d.fakedsplit_pattern, [0x00, 0xff]);
    assert!(
        describe(&strategy.profiles[0]).contains("разрез 1,midsld,sniext+1 в обратном порядке")
    );

    // Шаблон перекрытия тоже можно задать hex-значением.
    let overlapped = format!("{text}seqovl = 4\nseqovl-pattern = \"0x0102\"\n");
    let d = &Strategy::parse(&overlapped, &base, None).unwrap().profiles[0].desync;
    assert_eq!(d.split_overlap, [1, 2, 1, 2]);

    // `fakedsplit` умолчания «второй байт» не получает: без позиций он режет первый байт сам.
    let forged = text
        .replace("multidisorder", "fakedsplit")
        .replace("split-pos = [1, \"midsld\", \"sniext+1\"]\n", "");
    let strategy = Strategy::parse(&forged, &base, None).unwrap();
    let d = &strategy.profiles[0].desync;
    assert!(d.fakedsplit && d.split && !d.disorder);
    assert!(d.split_positions.is_empty() && d.split_markers.is_empty());
    assert!(describe(&strategy.profiles[0]).contains("разрез  с фейками"));
    // Обычному разрезу без позиций достаётся второй байт.
    let plain = forged.replace("fakedsplit", "multisplit");
    let d = &Strategy::parse(&plain, &base, None).unwrap().profiles[0].desync;
    assert_eq!(d.split_positions, [2]);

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
            text.replace("\"0x00ff\"", "\"0x0\""),
            "шаблон fakedsplit: не разобрать hex «0x0»",
        ),
        (
            text.replace("\"0x00ff\"", "\"0xzz\""),
            "шаблон fakedsplit: не разобрать hex «0xzz»",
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
    std::fs::write(
        base.join("lists/hosts.txt"),
        "example.com
",
    )
    .unwrap();
    std::fs::write(
        base.join("lists/ips.txt"),
        "10.0.0.0/8
",
    )
    .unwrap();
    std::fs::write(base.join("bin/syn.bin"), [9u8; 20]).unwrap();
    let text = r#"
name = "syn"
[[profile]]
name = "syn"
proto = "tcp"
ipset = ["ips.txt"]
[profile.desync]
mode = ["syndata", "multidisorder"]
fake-syndata = "0x0102"

[[profile]]
name = "forged"
proto = "tcp"
hostlist = ["hosts.txt"]
[profile.desync]
mode = ["fake", "hostfakesplit"]
hostfakesplit-host = "www.google.com"
hostfakesplit-altorder = true

[[profile]]
name = "from-file"
proto = "tcp"
ipset = ["ips.txt"]
[profile.desync]
mode = "syndata"
fake-syndata = "bin/syn.bin"
"#;
    let strategy = Strategy::parse(text, &base, None).unwrap();
    let d = &strategy.profiles[0].desync;
    assert!(d.syndata && d.split && d.disorder && !d.fake);
    assert_eq!(d.fake_syndata, [1, 2]);
    assert!(describe(&strategy.profiles[0]).contains("SYN с данными 2 байт"));
    let d = &strategy.profiles[1].desync;
    assert!(d.hostfakesplit && d.fake && d.split);
    assert_eq!(d.hfs_host.as_deref(), Some("www.google.com"));
    assert!(d.hfs_altorder);
    assert!(
        describe(&strategy.profiles[1]).contains("разрез  с фейком имени хоста (www.google.com)")
    );
    // Данные SYN из файла.
    assert!(strategy.profiles[2].desync.syndata);
    assert_eq!(strategy.profiles[2].desync.fake_syndata, [9u8; 20]);
    // Имя без значения — ошибка; неизвестный режим — ошибка с подсказкой.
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
}

#[test]
fn fake_specs_and_tls_mods_are_read() {
    let base = temp_dir("tlsmod");
    std::fs::write(
        base.join("lists/hosts.txt"),
        "example.com
",
    )
    .unwrap();
    std::fs::write(
        base.join("lists/ips.txt"),
        "10.0.0.0/8
",
    )
    .unwrap();
    let text = r#"
name = "фейки"
[[profile]]
name = "a"
proto = "tcp"
hostlist = ["hosts.txt"]
[profile.desync]
mode = ["fake"]
fake-tls = ["0x00000000", "!"]
fake-tls-mod = ["rnd", "dupsid", "sni=www.google.com"]
fake-unknown = ["0x0102"]
"#;
    let strategy = Strategy::parse(text, &base, None).unwrap();
    let d = &strategy.profiles[0].desync;
    assert_eq!(d.fake_tls.len(), 2);
    assert_eq!(d.fake_tls[0], [0, 0, 0, 0]);
    // Встроенный фейк с новым именем: «www.microsoft.com» (17) → «www.google.com» (14).
    assert_eq!(d.fake_tls[1].len(), crate::tlsfake::BUILTIN.len() - 3);
    assert_eq!(d.fake_tls[1][..3], crate::tlsfake::BUILTIN[..3]);
    assert_eq!(
        u16::from_be_bytes([d.fake_tls[1][3], d.fake_tls[1][4]]) as usize + 5,
        d.fake_tls[1].len(),
        "длина записи сходится с размером"
    );
    assert_eq!(d.fake_tls[1][5], 1, "рукопожатие");
    assert_eq!(
        crate::packet::tls::client_hello_sni(&d.fake_tls[1]).unwrap(),
        b"www.google.com"
    );
    assert_eq!(
        d.tls_mod,
        crate::config::TlsFakeMod {
            rnd: true,
            dup_sid: true
        }
    );
    assert_eq!(d.fake_unknown, [[1, 2]]);
    // Встроенный фейк — только для TLS.
    let bad = text.replace("fake-unknown = [\"0x0102\"]", "fake-unknown = [\"!\"]");
    assert!(
        Strategy::parse(&bad, &base, None)
            .unwrap_err()
            .contains("«!» — встроенный фейк — есть только для TLS и HTTP")
    );
    // Неизвестная правка, sni без фейка, sni на не ClientHello, пустое имя.
    let cases = [
        (
            text.replace("\"rnd\"", "\"padencap\""),
            "неизвестная правка фейка «padencap»",
        ),
        (
            text.replace(
                "fake-tls = [\"0x00000000\", \"!\"]
",
                "",
            ),
            "sni= в fake-tls-mod, а fake-tls не задан",
        ),
        (
            text.replace(
                "fake-tls = [\"0x00000000\", \"!\"]",
                "fake-tls = [\"!\", \"0x00000000\"]",
            ),
            "не ClientHello с именем",
        ),
        (
            text.replace("sni=www.google.com", "sni="),
            "имя хоста из 1..=63",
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
    std::fs::write(
        base.join("lists/ips.txt"),
        "10.0.0.0/8
",
    )
    .unwrap();
    std::fs::write(
        base.join("lists/exclude.txt"),
        "bad.example.com
",
    )
    .unwrap();
    let text = r#"
name = "отбор"
[[profile]]
name = "v4"
proto = "tcp"
ports = [80, 443]
l3 = "ipv4"
ipset = ["ips.txt"]
hostlist-exclude = ["exclude.txt"]
hostlist-exclude-domains = ["fonts.googleapis.com", "fonts.gstatic.com"]

[[profile]]
name = "any"
proto = "tcp"
"#;
    let strategy = Strategy::parse(text, &base, None).unwrap();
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
