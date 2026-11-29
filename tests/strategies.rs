//! Все файлы стратегий из папки репозитория загружаются — приёмка этапа 6 плана.
//!
//! Листы и заготовки лежат в сборке запрета, которой в репозитории нет, поэтому
//! для каждого файла строится временное дерево с заглушками: каждый лист —
//! две записи, каждая заготовка — несколько байт.

use rabz::strategy::{L3, Proto, Strategy};
use std::path::PathBuf;

fn strategies_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("strategies")
}

/// Слова в кавычках, не разделённые путём: имена листов.
fn quoted_names(text: &str) -> impl Iterator<Item = &str> {
    text.split('"').skip(1).step_by(2)
}

/// Временное дерево с теми же файлами стратегий и заглушками вместо сборки.
/// `tag` различает деревья параллельных проверок.
fn stub_tree(tag: &str, files: &[PathBuf]) -> PathBuf {
    let root = std::env::temp_dir().join(format!("rabz-strategies-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for sub in ["strategies", "bin", "lists"] {
        std::fs::create_dir_all(root.join(sub)).unwrap();
    }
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
            std::fs::write(root.join("bin").join(&name), [0x16u8, 3, 1, 0, 4, 2]).unwrap();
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

#[test]
fn every_strategy_file_loads() {
    let mut files: Vec<PathBuf> = std::fs::read_dir(strategies_dir())
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "toml"))
        .collect();
    files.sort();
    // 22 стратегии сборки и файл, воспроизводящий службу zapret.
    assert_eq!(files.len(), 23, "{files:#?}");

    let root = stub_tree("all", &files);
    let lists = root.join("lists");
    let mut loaded = 0;
    for file in &files {
        let name = file.file_name().unwrap().to_string_lossy();
        let strategy = Strategy::load(
            &root.join("strategies").join(file.file_name().unwrap()),
            Some(&lists),
        )
        .unwrap_or_else(|error| panic!("{name}: {error}"));
        // Порядок профилей как в команде winws.exe: QUIC, голос, медиа, YouTube, домены…
        let profiles = &strategy.profiles;
        assert!(
            matches!(profiles.len(), 6 | 9),
            "{name}: {} профилей",
            profiles.len()
        );
        assert_eq!(profiles[0].proto, Proto::Udp, "{name}");
        assert!(profiles[0].matches_port(443), "{name}");
        assert_eq!(profiles[1].proto, Proto::Udp, "{name}");
        assert_eq!(profiles[2].proto, Proto::Tcp, "{name}");
        assert!(profiles[2].matches_port(8443), "{name}");
        if profiles.len() == 9 {
            assert!(
                profiles[2].matches_port(2053) && !profiles[2].matches_port(443),
                "{name}"
            );
            assert!(
                profiles[3].matches_port(443) && profiles[3].hostlist.is_some(),
                "{name}"
            );
            assert!(
                profiles[4].matches_port(80)
                    && profiles[4].matches_port(443)
                    && profiles[4].hostlist.is_some()
                    && profiles[4].hostlist_exclude.is_some(),
                "{name}"
            );
            assert!(profiles[7].desync.any_protocol, "{name}");
            assert!(profiles[8].desync.any_protocol, "{name}");
        }
        // У первого профиля везде хостлисты и исключения.
        assert_eq!(
            profiles[0].hostlist.as_ref().map(|list| !list.is_empty()),
            Some(true),
            "{name}"
        );
        assert!(profiles[0].ipset_exclude.is_some(), "{name}");
        // Порты профиля — в перехвате: без них профиль ничего не увидит.
        let capture = strategy.capture();
        assert!(
            capture.tcp.iter().any(|range| range.contains(443)),
            "{name}"
        );
        assert!(
            capture.udp.iter().any(|range| range.contains(443)),
            "{name}"
        );
        // Источники обновления листов те же, что у службы zapret.
        assert_eq!(strategy.update.sources.len(), 5, "{name}");
        loaded += 1;
    }
    assert_eq!(loaded, 23);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn the_service_strategy_and_the_alt5_file_are_what_they_claim() {
    let files: Vec<PathBuf> = ["zapret-discord-youtube-1.10.4.toml", "general-alt5.toml"]
        .iter()
        .map(|name| strategies_dir().join(name))
        .collect();
    let root = stub_tree("two", &files);
    let lists = root.join("lists");

    // Служба zapret на машине разработки: девять профилей, автолист ведёт профиль доменов.
    let service = Strategy::load(
        &root.join("strategies").join(files[0].file_name().unwrap()),
        Some(&lists),
    )
    .unwrap();
    assert_eq!(service.profiles.len(), 9);
    let autolists: Vec<&str> = service
        .profiles
        .iter()
        .filter(|profile| profile.desync.autolist)
        .map(|profile| profile.name.as_str())
        .collect();
    assert_eq!(autolists, ["domain"]);
    assert_eq!(service.autolist_file, Some(lists.join("list-auto.txt")));

    // general (ALT5): шесть профилей, разрез в обратном порядке с SYN с данными, только IPv4.
    let alt5 = Strategy::load(
        &root.join("strategies").join(files[1].file_name().unwrap()),
        Some(&lists),
    )
    .unwrap();
    assert_eq!(alt5.profiles.len(), 6);
    assert!(alt5.profiles.iter().all(|profile| !profile.desync.autolist));
    assert_eq!(alt5.autolist_file, None);
    let all_ports = &alt5.profiles[2];
    assert_eq!(all_ports.name, "all-ports");
    assert_eq!(all_ports.l3, Some(L3::Ipv4));
    assert!(all_ports.desync.syndata && all_ports.desync.disorder && !all_ports.desync.fake);
    assert!(all_ports.hostlist.is_none() && all_ports.ipset.is_none());
    assert!(all_ports.ipset_exclude.is_some());
    let _ = std::fs::remove_dir_all(&root);
}
