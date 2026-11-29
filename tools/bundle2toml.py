#!/usr/bin/env python3
"""Стратегии сборки zapret-discord-youtube (bat) — в файлы стратегий движка (TOML).

    python -I tools/bundle2toml.py --bundle <папка сборки> --out strategies

Сборка хранит каждую стратегию как bat-файл с одной командой ``winws.exe``:
профили разделены ``--new``. Скрипт разбирает команду и записывает каждый
профиль в TOML так, как его читает движок. Что не переносится, сказано в
``docs/strategies.md``.

Неизвестный параметр — ошибка: новая версия сборки не должна терять параметры
молча. Только стандартная библиотека.
"""

import argparse
import json
import re
import sys
from pathlib import Path

# Перехват в ядре движок строит сам — из портов профилей; порты игрового фильтра
# service.bat подставляет как 1024-65535, когда фильтр выключен.
VARIABLES = {"%GameFilterTCP%": "1024-65535", "%GameFilterUDP%": "1024-65535"}

# Имена профилей по порядку — как у стратегии, воспроизводящей службу zapret.
NAMES = {
    9: [
        "quic-hostlist",
        "discord-voice",
        "discord-media",
        "youtube",
        "domain",
        "quic-ipset",
        "web-ipset",
        "tcp-any",
        "udp-any",
    ],
    6: [
        "quic-hostlist",
        "discord-voice",
        "all-ports",
        "game-tcp",
        "quic-ipset",
        "udp-any",
    ],
}

# В девятипрофильных стратегиях автолист ведёт профиль общих доменов.
AUTOLIST_AT = {9: 4}

DETECTOR = """\
[detector]
fail-threshold = 3
fail-window = 60
retrans-threshold = 3
autolist = "list-auto.txt"
"""

UPDATE = """\
[update]
base-url = "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/main"
"ipset-all.txt" = ".service/ipset-service.txt"
"ipset-exclude.txt" = "lists/ipset-exclude.txt"
"list-exclude.txt" = "lists/list-exclude.txt"
"list-general.txt" = "lists/list-general.txt"
"list-google.txt" = "lists/list-google.txt"
"""

FAKE_KEYS = {
    "--dpi-desync-fake-quic": "fake-quic",
    "--dpi-desync-fake-tls": "fake-tls",
    "--dpi-desync-fake-http": "fake-http",
    "--dpi-desync-fake-unknown": "fake-unknown",
    "--dpi-desync-fake-discord": "fake-discord",
    "--dpi-desync-fake-stun": "fake-stun",
    "--dpi-desync-fake-unknown-udp": "fake-unknown-udp",
}

LIST_KEYS = {
    "--hostlist": "hostlist",
    "--hostlist-exclude": "hostlist-exclude",
    "--ipset": "ipset",
    "--ipset-exclude": "ipset-exclude",
}

# Порядок ключей воздействия в файле.
DESYNC_ORDER = [
    "mode",
    "repeats",
    "fake-quic",
    "fake-tls",
    "fake-http",
    "fake-unknown",
    "fake-discord",
    "fake-stun",
    "fake-unknown-udp",
    "fake-tls-mod",
    "split-pos",
    "seqovl",
    "seqovl-pattern",
    "fakedsplit-pattern",
    "hostfakesplit-host",
    "hostfakesplit-altorder",
    "fooling",
    "badseq-increment",
    "ip-id",
    "any-protocol",
    "cutoff",
]


class ConvertError(Exception):
    """Файл не разобрался: сообщение называет файл и причину."""


def read_bat(path: Path) -> str:
    data = path.read_bytes()
    for encoding in ("utf-8-sig", "cp866"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    raise ConvertError(f"{path.name}: не разобраться в кодировке")


def command_of(text: str, name: str) -> str:
    """Командная строка winws.exe — строки продолжения склеены."""
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if "winws.exe" not in line:
            continue
        head = line.split("winws.exe", 1)[1].lstrip('" \t')
        parts = [head]
        while parts[-1].rstrip().endswith("^"):
            parts[-1] = parts[-1].rstrip()[:-1]
            index += 1
            if index >= len(lines):
                raise ConvertError(f"{name}: обрыв продолжения строки")
            parts.append(lines[index].rstrip())
        return " ".join(parts)
    raise ConvertError(f"{name}: нет команды winws.exe")


def tokenize(command: str) -> list[str]:
    tokens, current, quoted = [], [], False
    for char in command:
        if char == '"':
            quoted = not quoted
            continue
        if char.isspace() and not quoted:
            if current:
                tokens.append("".join(current))
                current = []
            continue
        current.append(char)
    if current:
        tokens.append("".join(current))
    return tokens


def expand(value: str) -> str:
    for variable, replacement in VARIABLES.items():
        value = value.replace(variable, replacement)
    # В bat «!» экранируется как «^!» при отложенном раскрытии.
    value = value.replace("^!", "!")
    return value.replace("%BIN%", "bin/").replace("%LISTS%", "")


def ports(value: str, name: str) -> list:
    out = []
    for item in value.split(","):
        item = item.strip()
        if not item:
            continue
        if re.fullmatch(r"\d+", item):
            number = int(item)
            if number > 65535:
                raise ConvertError(f"{name}: порт {item} больше 65535")
            out.append(number)
        elif re.fullmatch(r"\d+-\d+", item):
            first, last = map(int, item.split("-"))
            if first > last or last > 65535:
                raise ConvertError(f"{name}: неверный диапазон портов {item}")
            out.append(item)
        else:
            raise ConvertError(f"{name}: не разобрать порт «{item}»")
    return out


def split_positions(value: str, name: str) -> list:
    out = []
    for item in value.split(","):
        item = item.strip()
        if re.fullmatch(r"\d+", item):
            out.append(int(item))
        elif re.fullmatch(r"[a-z]+(?:[+-]\d+)?", item):
            out.append(item)
        else:
            raise ConvertError(f"{name}: не разобрать позицию разреза «{item}»")
    return out


def hostfakesplit_mod(value: str, name: str) -> dict:
    out = {}
    for item in value.split(","):
        key, _, arg = item.partition("=")
        if key == "host" and arg:
            out["hostfakesplit-host"] = arg
        elif key == "altorder" and arg in ("0", "1"):
            if arg == "1":
                out["hostfakesplit-altorder"] = True
        elif key == "none" and not arg:
            pass
        else:
            raise ConvertError(f"{name}: не разобрать hostfakesplit-mod «{item}»")
    return out


def convert_profile(args: list[tuple[str, str]], name: str, index: int) -> dict:
    profile = {"lists": {}, "desync": {}}
    modes = []
    for option, raw in args:
        value = expand(raw)
        if option in ("--wf-tcp", "--wf-udp"):
            continue
        if option == "--filter-l3":
            if value not in ("ipv4", "ipv6"):
                raise ConvertError(f"{name}: filter-l3 «{value}»")
            profile["l3"] = value
        elif option in ("--filter-tcp", "--filter-udp"):
            profile["proto"] = "tcp" if option == "--filter-tcp" else "udp"
            profile["ports"] = ports(value, name)
        elif option == "--filter-l7":
            profile["l7"] = [item for item in value.split(",") if item]
        elif option in LIST_KEYS:
            profile["lists"].setdefault(LIST_KEYS[option], []).append(value)
        elif option in ("--hostlist-domains", "--hostlist-exclude-domains"):
            key = "hostlist-domains" if option == "--hostlist-domains" else "hostlist-exclude-domains"
            profile[key] = [item for item in value.split(",") if item]
        elif option == "--ip-id":
            if value not in ("seq", "zero"):
                raise ConvertError(f"{name}: ip-id «{value}»")
            profile["desync"]["ip-id"] = value
        elif option == "--dpi-desync":
            modes = [item for item in value.split(",") if item]
        elif option == "--dpi-desync-repeats":
            profile["desync"]["repeats"] = int(value)
        elif option in FAKE_KEYS:
            profile["desync"].setdefault(FAKE_KEYS[option], []).append(value)
        elif option == "--dpi-desync-fake-tls-mod":
            profile["desync"]["fake-tls-mod"] = value.split(",")
        elif option == "--dpi-desync-split-seqovl":
            profile["desync"]["seqovl"] = int(value)
        elif option == "--dpi-desync-split-seqovl-pattern":
            profile["desync"]["seqovl-pattern"] = value
        elif option == "--dpi-desync-split-pos":
            profile["desync"]["split-pos"] = split_positions(value, name)
        elif option == "--dpi-desync-fakedsplit-pattern":
            profile["desync"]["fakedsplit-pattern"] = value
        elif option == "--dpi-desync-hostfakesplit-mod":
            profile["desync"].update(hostfakesplit_mod(value, name))
        elif option == "--dpi-desync-fooling":
            profile["desync"]["fooling"] = value.split(",")
        elif option == "--dpi-desync-badseq-increment":
            profile["desync"]["badseq-increment"] = int(value)
        elif option == "--dpi-desync-any-protocol":
            if value == "1":
                profile["desync"]["any-protocol"] = True
        elif option == "--dpi-desync-cutoff":
            profile["desync"]["cutoff"] = value
        else:
            raise ConvertError(f"{name}: неизвестный параметр {option}")

    unknown = [mode for mode in modes if mode not in (
        "syndata", "fake", "multisplit", "multidisorder", "fakedsplit", "hostfakesplit")]
    if unknown:
        raise ConvertError(f"{name}: воздействие {unknown} движок не умеет")
    if "proto" not in profile:
        # Профиль задан одним протоколом прикладного уровня: порты в bat ограничивал
        # только фильтр в ядре. QUIC, Discord и STUN живут в UDP.
        udp_only = {"quic", "discord", "stun"}
        l7 = set(profile.get("l7", []))
        if l7 and l7 <= udp_only:
            profile["proto"] = "udp"
        else:
            raise ConvertError(f"{name}: профиль без --filter-tcp/--filter-udp")
    # Листы — из временного словаря в профиль.
    profile.update(profile.pop("lists"))
    if modes:
        # Первым в --dpi-desync может стоять режим для SYN.
        mode = (["syndata"] if modes[0] == "syndata" else []) + [m for m in modes if m != "syndata"]
        profile["desync"]["mode"] = mode
    desync = profile["desync"]
    if "fake" in modes and profile["proto"] == "tcp":
        # Что zapret подставляет сам, записано явно: без своего фейка он шлёт
        # встроенный ClientHello с правками rnd,rndsni,dupsid и встроенный запрос HTTP.
        # Правки по умолчанию — только у встроенного фейка: заданный файлом идёт без правок.
        if "fake-tls" not in desync:
            desync["fake-tls"] = ["!"]
            desync.setdefault("fake-tls-mod", ["rnd", "rndsni", "dupsid"])
        desync.setdefault("fake-http", ["!"])
    return profile


def quote(value) -> str:
    return json.dumps(value, ensure_ascii=False)


def render_list(items) -> str:
    parts = [str(item) if isinstance(item, int) else quote(item) for item in items]
    return "[" + ", ".join(parts) + "]"


def render_value(key: str, value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, list):
        return render_list(value)
    return quote(value)


def render(profile: dict, name: str, autolist: bool) -> list[str]:
    out = [f"[[profile]]", f"name = {quote(name)}"]
    out += [f"proto = {quote(profile['proto'])}"]
    if "l3" in profile:
        out.append(f"l3 = {quote(profile['l3'])}")
    if profile.get("ports"):
        out.append(f"ports = {render_list(profile['ports'])}")
    if profile.get("l7"):
        out.append(f"l7 = {render_list(profile['l7'])}")
    for key in ("hostlist", "hostlist-domains", "hostlist-exclude", "hostlist-exclude-domains",
                "ipset", "ipset-exclude"):
        if profile.get(key):
            out.append(f"{key} = {render_list(profile[key])}")
    if autolist:
        out.append("# Профиль ведёт автолист: хосты из list-auto.txt обрабатываются как записанные в хостлисте.")
        out.append("autolist = true")
    desync = profile["desync"]
    if desync:
        out.append("")
        out.append("[profile.desync]")
        for key in DESYNC_ORDER:
            if key in desync:
                out.append(f"{key} = {render_value(key, desync[key])}")
    out.append("")
    return out


def output_name(bat: Path) -> str:
    match = re.fullmatch(r"general(?: \((.+)\))?", bat.stem)
    if not match:
        return None
    suffix = (match.group(1) or "").lower().replace(" ", "-")
    return "general" + (f"-{suffix}" if suffix else "") + ".toml"


def convert(bat: Path) -> tuple[str, str]:
    text = read_bat(bat)
    tokens = tokenize(command_of(text, bat.name))
    profiles_args: list[list[tuple[str, str]]] = [[]]
    for token in tokens:
        if token == "--new":
            profiles_args.append([])
            continue
        option, separator, value = token.partition("=")
        if not separator or not option.startswith("--"):
            raise ConvertError(f"{bat.name}: не разобрать параметр «{token}»")
        profiles_args[-1].append((option, value))
    profiles = [convert_profile(args, bat.name, index) for index, args in enumerate(profiles_args)]
    if any(not args for args in profiles_args):
        raise ConvertError(f"{bat.name}: пустой профиль")
    # Самопроверка: каждый лист и каждая заготовка команды попадает в файл.
    for args, profile in zip(profiles_args, profiles):
        for option, key in LIST_KEYS.items():
            wanted = sum(1 for name, _ in args if name == option)
            if len(profile.get(key, [])) != wanted:
                raise ConvertError(f"{bat.name}: {option} встречается {wanted} раз, в файле {len(profile.get(key, []))}")
        # Заготовки: явные — в файле в том же порядке; сверх них могут стоять
        # только дописанные умолчания zapret.
        for option, key in FAKE_KEYS.items():
            explicit = [expand(value) for name, value in args if name == option]
            written = profile["desync"].get(key, [])
            if written[:len(explicit)] != explicit:
                raise ConvertError(f"{bat.name}: заготовки {option} в файле отличаются от команды")
            extra = written[len(explicit):]
            # Сверх явных заготовок дописывается только встроенный фейк TLS или HTTP.
            if extra and extra != ["!"]:
                raise ConvertError(f"{bat.name}: лишние заготовки {key}: {extra}")
    count = len(profiles)
    names = NAMES.get(count)
    if names is None:
        names = [f"profile-{index + 1}" for index in range(count)]
    autolist_at = AUTOLIST_AT.get(count, -1)

    stem = output_name(bat)
    out = [
        f"# Стратегия «{bat.stem}» сборки zapret-discord-youtube — перенесена из {bat.name}",
        "# tools/bundle2toml.py (ядро zapret 72.9). Профили — в порядке команды winws.exe.",
        "",
        f'name = "{stem[:-5]}"',
        "",
        "[files]",
        'base = ".."',
        "",
    ]
    for index, profile in enumerate(profiles):
        out += render(profile, names[index], index == autolist_at)
    if autolist_at >= 0:
        out += ["", DETECTOR.rstrip(), ""]
    out += ["", UPDATE.rstrip(), ""]
    return stem, "\n".join(out)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--bundle", required=True, type=Path, help="папка сборки с general*.bat")
    parser.add_argument("--out", required=True, type=Path, help="папка файлов стратегий")
    args = parser.parse_args(argv)
    bats = sorted(path for path in args.bundle.glob("general*.bat"))
    if not bats:
        print(f"в {args.bundle} нет general*.bat", file=sys.stderr)
        return 1
    args.out.mkdir(parents=True, exist_ok=True)
    for bat in bats:
        try:
            stem, text = convert(bat)
        except ConvertError as error:
            print(error, file=sys.stderr)
            return 1
        (args.out / stem).write_text(text, encoding="utf-8", newline="\n")
        print(f"{bat.name} -> {stem}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
