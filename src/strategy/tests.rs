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
hostlist = ["lists/hosts.txt", "lists/hosts-user.txt"]
hostlist-domains = ["discord.media"]
hostlist-exclude = ["lists/exclude.txt"]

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
ipset = ["lists/ips.txt"]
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
autolist = "lists/auto.txt"
"#;

fn sample(base: &Path) -> Strategy {
    std::fs::write(base.join("lists/hosts.txt"), "# комментарий\nexample.com\n").unwrap();
    std::fs::write(base.join("lists/hosts-user.txt"), "user.net\n").unwrap();
    std::fs::write(base.join("lists/exclude.txt"), "bad.example.com\n").unwrap();
    std::fs::write(base.join("lists/ips.txt"), "10.0.0.0/8\n").unwrap();
    std::fs::write(base.join("bin/tls.bin"), [0x16u8, 3, 1, 0, 1, 1]).unwrap();
    std::fs::write(base.join("bin/udp.bin"), [7u8; 5]).unwrap();
    Strategy::parse(SAMPLE, base).unwrap()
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
ipset = ["lists/ips.txt"]
[[profile]]
proto = "udp"
ipset = ["lists/ips.txt"]
[[profile]]
proto = "udp"
ipset = ["lists/ips.txt"]
"#;
    let strategy = Strategy::parse(text, &base).unwrap();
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
        "[[profile]]\nproto = \"tcp\"\nhostlist = [\"lists/h.txt\"]\n[files]\nbase = \"bundle\"\n",
    )
    .unwrap();
    let strategy = Strategy::load(&root.join("strategy.toml")).unwrap();
    assert!(
        strategy.profiles[0]
            .hostlist
            .as_ref()
            .unwrap()
            .contains(b"example.com")
    );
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
            "[[profile]]\nname = \"x\"\nproto = \"tcp\"\nhostlist = [\"lists/none.txt\"]\n",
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
        let error = Strategy::parse(text, &base).unwrap_err();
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
