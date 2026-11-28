//! Обновление листов из репозитория запрета.
//!
//! Какие листы откуда брать, записано в стратегии — таблица `[update]`: имя
//! файла в папке листов и его адрес у репозитория. Скачивает системный
//! `curl.exe`: своя сетевая библиотека движку не нужна, как и тестеру.
//!
//! Скачанный лист проверяется тем же разбором, что и при загрузке стратегии:
//! вдруг опустевший, располовиненный или с новым мусором не ставится, прежний
//! остаётся на месте. Заменённый лист сохраняется рядом с суффиксом `.bak`.
//!
//! Работающий движок листы не перечитывает, поэтому после обновления служба
//! перезапускается; движок в консоли нужно перезапустить руками.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::app::Output;
use crate::lists::{HostList, IpSet};
use crate::service::{self, State};
use crate::strategy::Strategy;

/// Что делать со скачанным листом.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Совпадает с прежним до последней строки.
    Unchanged,
    /// Поставить: записи и строки до и после.
    Replace {
        before: usize,
        after: usize,
        added: usize,
        removed: usize,
    },
    /// Не ставить и почему.
    Reject(String),
}

/// Разобранный лист: сколько записей и сколько строк не разобралось.
struct Parsed {
    entries: usize,
    skipped: usize,
}

fn parse(name: &str, text: &str) -> Parsed {
    // Ипсет от хостлиста отличается по имени файла, как в запрете: `ipset-…`.
    if name.starts_with("ipset") {
        let ipset = IpSet::from_text(text);
        Parsed {
            entries: ipset.len(),
            skipped: ipset.skipped,
        }
    } else {
        let hostlist = HostList::from_text(text);
        Parsed {
            entries: hostlist.len(),
            skipped: hostlist.skipped,
        }
    }
}

/// Строки листа без пустых и концевых пробелов; переводы строк приведены к одному виду.
fn lines(text: &str) -> Vec<&str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect()
}

/// Сравнивает новый лист с прежним: тот же ли он, что меняется и не испорчен ли.
pub fn compare(name: &str, old: &str, new: &str) -> Verdict {
    let (old_lines, new_lines) = (lines(old), lines(new));
    let mut old_sorted = old_lines.clone();
    old_sorted.sort_unstable();
    let mut new_sorted = new_lines.clone();
    new_sorted.sort_unstable();
    // Тот же набор строк в другом порядке или с другими концами строк — тот же список.
    if old_sorted == new_sorted {
        return Verdict::Unchanged;
    }
    let (old, new) = (parse(name, old), parse(name, new));
    if new.entries == 0 {
        return Verdict::Reject(
            "в скачанном файле нет ни одной записи — только комментарии и мусор".to_owned(),
        );
    }
    if old.entries > 0 && new.entries * 2 < old.entries {
        return Verdict::Reject(format!(
            "записей стало меньше половины: {} вместо {}, — похоже, скачался не тот файл",
            new.entries, old.entries
        ));
    }
    if new.skipped > old.skipped {
        return Verdict::Reject(format!(
            "неразобранных строк стало больше: {} вместо {}",
            new.skipped, old.skipped
        ));
    }
    // Что добавилось и что ушло, считаем по строкам, а не по записям: у ипсета
    // соседние подсети склеиваются, и число записей со строками не сходится.
    let absent = |sorted: &[&str], line: &str| sorted.binary_search(&line).is_err();
    Verdict::Replace {
        before: old.entries,
        after: new.entries,
        added: new_lines
            .iter()
            .filter(|line| absent(&old_sorted, line))
            .count(),
        removed: old_lines
            .iter()
            .filter(|line| absent(&new_sorted, line))
            .count(),
    }
}

/// Скачивает `url` в `to` системным `curl.exe` из System32 — не тем, что может
/// лежать в рабочей папке.
fn download(url: &str, to: &Path) -> Result<(), String> {
    let system =
        std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let curl = system.join("System32").join("curl.exe");
    // Блокирование проверки отзыва сертификата не должно ломать загрузку: так же
    // делает сборка запрета (`--ssl-no-revoke`).
    let status = Command::new(&curl)
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--ssl-revoke-best-effort",
            "--max-time",
            "120",
            "--retry",
            "2",
            "--output",
        ])
        .arg(to)
        .arg(url)
        .status()
        .map_err(|error| {
            format!(
                "не запустить {}: {error} (curl.exe есть в Windows 10 начиная с 1803)",
                curl.display()
            )
        })?;
    if !status.success() {
        let _ = std::fs::remove_file(to);
        return Err(format!(
            "curl.exe завершился с кодом {}",
            status.code().unwrap_or(1)
        ));
    }
    Ok(())
}

/// Ставит скачанный лист на место прежнего; прежний — рядом, с суффиксом `.bak`.
fn install(target: &Path, downloaded: &Path) -> std::io::Result<()> {
    let mut backup = target.file_name().unwrap_or_default().to_os_string();
    backup.push(".bak");
    let backup = target.with_file_name(backup);
    if target.exists() {
        let _ = std::fs::remove_file(&backup);
        std::fs::rename(target, &backup)?;
        if let Err(error) = std::fs::rename(downloaded, target) {
            // Новый не встал — возвращаем прежний на место.
            let _ = std::fs::rename(&backup, target);
            return Err(error);
        }
    } else {
        std::fs::rename(downloaded, target)?;
    }
    Ok(())
}

/// Обновляет листы стратегии в папке `lists_dir`.
///
/// `check` — только показать, что изменится, ничего не трогая. Возвращает,
/// всё ли прошло без ошибок.
pub fn run(
    strategy: &Strategy,
    lists_dir: &Path,
    check: bool,
    service: &str,
    output: &Output,
) -> Result<bool, String> {
    let sources = &strategy.update.sources;
    if sources.is_empty() {
        output.line(format!(
            "В стратегии «{}» не сказано, откуда брать листы: нужна таблица [update].",
            strategy.name
        ));
        return Ok(true);
    }
    let running = !check && service::state(service).is_ok_and(|state| state == State::Running);
    let mut ok = true;
    let mut replaced = 0usize;
    for source in sources {
        let target = lists_dir.join(&source.file);
        let old = std::fs::read_to_string(&target).unwrap_or_default();
        let mut downloaded = target.file_name().unwrap_or_default().to_os_string();
        downloaded.push(".download");
        let downloaded = target.with_file_name(downloaded);
        output.line(format!("{}  <-  {}", source.file, source.url));
        if let Err(error) = download(&source.url, &downloaded) {
            ok = false;
            output.line(format!("  не скачался: {error}"));
            continue;
        }
        let new = std::fs::read_to_string(&downloaded).unwrap_or_default();
        match compare(&source.file, &old, &new) {
            Verdict::Unchanged => output.line("  без изменений"),
            Verdict::Reject(reason) => {
                ok = false;
                output.line(format!("  не ставится: {reason}"));
            }
            Verdict::Replace {
                before,
                after,
                added,
                removed,
            } => {
                let what = format!("{before} -> {after} записей, +{added} -{removed} строк");
                if check {
                    output.line(format!("  изменится: {what}"));
                } else {
                    match install(&target, &downloaded) {
                        Ok(()) => {
                            replaced += 1;
                            output
                                .line(format!("  обновлён: {what}; прежний — {}.bak", source.file));
                        }
                        Err(error) => {
                            ok = false;
                            output.line(format!("  не удалось заменить файл: {error}"));
                        }
                    }
                }
            }
        }
        let _ = std::fs::remove_file(&downloaded);
    }
    if replaced == 0 || check {
        return Ok(ok);
    }
    // Работающий движок читает листы только при старте.
    if running {
        match service::stop(service).and_then(|()| service::start(service)) {
            Ok(()) => output.line(format!(
                "Служба «{service}» перезапущена: листы читаются при старте движка."
            )),
            Err(error) => {
                ok = false;
                output.line(format!(
                    "Служба «{service}» не перезапустилась: {error} — запустите её командой rabz start."
                ));
            }
        }
    } else {
        output.line("Движок, работающий в консоли, перезапустите: листы он читает при старте.");
    }
    Ok(ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_list_is_unchanged_however_its_line_endings() {
        let old = "a.example\nb.example\n";
        assert_eq!(compare("list-a.txt", old, old), Verdict::Unchanged);
        assert_eq!(
            compare("list-a.txt", old, "b.example\r\na.example\r\n\n"),
            Verdict::Unchanged
        );
    }

    #[test]
    fn a_changed_list_counts_entries_and_lines() {
        let old = "^youtube.com\ndiscord.com\n# комментарий\n";
        let new = "^youtube.com\ndiscord.com\n^twitter.com\n";
        assert_eq!(
            compare("list-general.txt", old, new),
            Verdict::Replace {
                before: 2,
                after: 3,
                added: 1,
                removed: 1,
            }
        );
        let old = "1.0.0.0/24\n2.0.0.0/24\n";
        let new = "1.0.0.0/24\n3.0.0.0/24\n4.0.0.0/24\n";
        assert_eq!(
            compare("ipset-all.txt", old, new),
            Verdict::Replace {
                before: 2,
                after: 3,
                added: 2,
                removed: 1,
            }
        );
    }

    #[test]
    fn a_broken_download_is_rejected() {
        let old = "1.0.0.0/24\n2.0.0.0/24\n3.0.0.0/24\n4.0.0.0/24\n";
        // Пустой или один комментарий вместо листа.
        assert!(matches!(
            compare("ipset-all.txt", old, ""),
            Verdict::Reject(_)
        ));
        assert!(matches!(
            compare("ipset-all.txt", old, "# здесь был список\n"),
            Verdict::Reject(_)
        ));
        // Располовиненный: в папке lists репозитория лежит заглушка из одной записи.
        let verdict = compare("ipset-all.txt", old, "203.0.113.113/32\n");
        assert!(matches!(&verdict, Verdict::Reject(reason) if reason.contains("меньше половины")));
        // Новый мусор: строк, которые не разобрать, стало больше.
        let dirty = format!("{old}это не адрес\n");
        let verdict = compare("ipset-all.txt", old, &dirty);
        assert!(matches!(&verdict, Verdict::Reject(reason) if reason.contains("неразобранных")));
        // Ровно половина — ещё ставится: списки и уменьшаются.
        assert!(matches!(
            compare("ipset-all.txt", old, "1.0.0.0/24\n2.0.0.0/24\n"),
            Verdict::Replace {
                before: 4,
                after: 2,
                ..
            }
        ));
        // Мусор был и раньше — новый лист с тем же мусором не хуже прежнего.
        let old_dirty = format!("{old}это не адрес\n");
        assert!(matches!(
            compare(
                "ipset-all.txt",
                &old_dirty,
                &format!("{old_dirty}5.0.0.0/24\n")
            ),
            Verdict::Replace {
                before: 4,
                after: 5,
                ..
            }
        ));
    }

    #[test]
    fn install_keeps_the_old_list_as_bak_and_restores_it_on_failure() {
        let dir = std::env::temp_dir().join(format!("rabz-update-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (target, downloaded) = (dir.join("list.txt"), dir.join("list.txt.download"));
        std::fs::write(&target, "old\n").unwrap();
        std::fs::write(&downloaded, "new\n").unwrap();
        install(&target, &downloaded).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "new\n");
        assert_eq!(
            std::fs::read_to_string(dir.join("list.txt.bak")).unwrap(),
            "old\n"
        );
        assert!(!downloaded.exists());
        // Вторая замена обновляет и копию.
        std::fs::write(&downloaded, "newer\n").unwrap();
        install(&target, &downloaded).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("list.txt.bak")).unwrap(),
            "new\n"
        );
        // Нового файла нет — прежний возвращается на место, ошибка возвращается.
        assert!(install(&target, &dir.join("absent.download")).is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "newer\n");
        std::fs::write(
            &downloaded,
            "newer
",
        )
        .unwrap();
        // Листа ещё не было — скачанный просто становится им.
        install(&dir.join("fresh.txt"), &downloaded).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("fresh.txt")).unwrap(),
            "newer\n"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
