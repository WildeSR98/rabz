#!/usr/bin/env python3
"""Стратегии сборки zapret-discord-youtube 2.0.0 (bat, ядро zapret2) — в файлы
стратегий движка (TOML).

    python -I tools/bundle2toml.py --bundle <папка сборки> --command "general.bat" [--root C:\\zapret2]
    python -I tools/bundle2toml.py --bundle <папка сборки> --profiles "general.bat"
    python -I tools/bundle2toml.py --bundle <папка сборки> --out <папка стратегий>

Сборка хранит каждую стратегию как bat-файл с одной командой ``winws2.exe``:
профили разделены ``--new``, воздействия — ``--lua-desync=функция:аргумент=…``.
Переменные ``%BIN%``, ``%LISTS%``, ``%LUA%``, ``%GameFilterTCP%``,
``%GameFilterUDP%``, ``%YoutubeWSOptions%``, ``%YoutubeWSProfile%`` подставляет
``service.bat`` — здесь те же подстановки по тем же правилам. ``--command``
выдаёт готовую командную строку оригинала: ею запускают ``winws2.exe`` на
стенде, чтобы снять эталон.

``--out`` пишет по файлу стратегии на каждый bat сборки и файл службы
``zapret-discord-youtube-2.0.0.toml`` — команда ``general.bat`` с настройками
по умолчанию. Профиль становится ``[[profile]]``, каждое ``--lua-desync`` —
``[[profile.desync]]``; отбор по виду нагрузки и пределы действия, стоявшие в
профиле, уходят в те воздействия, на которые они действовали. Вид нагрузки
пишется только когда он отличается от умолчания воздействия.

Самопроверка: каждый параметр команды должен быть учтён при записи файла.
Параметр, которому конвертер не знает места, — ошибка, а не пропуск: новая
версия сборки не должна теряться молча. Только стандартная библиотека.
"""

import argparse
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path


class ConvertError(Exception):
    """Файл не разобрался: сообщение называет файл и причину."""


# --- Чтение -------------------------------------------------------------------


def read_text(path: Path) -> str:
    data = path.read_bytes()
    for encoding in ("utf-8-sig", "cp866", "cp1251"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    raise ConvertError(f"{path.name}: не разобраться в кодировке")


# --- Настройки сборки: те же подстановки, что делает service.bat ---------------


@dataclass
class Settings:
    """Что service.bat подставляет в команду вместо переменных."""
    game_tcp: str
    game_udp: str
    ws_mode: str
    ws_options: str = ""
    ws_profile: str = ""


def _anchor(text: str, pattern: str, name: str) -> str:
    match = re.search(pattern, text, re.IGNORECASE)
    if not match:
        raise ConvertError(f"{name}: не найти «{pattern}» — service.bat изменился")
    return match.group(1)


def _set_value(text: str, variable: str, name: str) -> str:
    """Первое непустое ``set "ПЕРЕМЕННАЯ=…"`` без ссылки на саму переменную:
    service.bat начинает раздел с обнулением."""
    for match in re.finditer(rf'^set "{re.escape(variable)}=(.*)"\r?$', text, re.MULTILINE):
        value = match.group(1).strip()
        if value and f"%{variable}%" not in value:
            return value
    raise ConvertError(f"{name}: не найти set {variable} — service.bat изменился")


def _valid_range(value: str) -> bool:
    """Проверка диапазона портов из :validate_game_filter_range."""
    value = value.replace(" ", "")
    if not value:
        return False
    for item in value.split(","):
        if not re.fullmatch(r"[1-9][0-9]*(?:-[1-9][0-9]*)?", item):
            return False
        first, _, last = item.partition("-")
        last = last or first
        if int(first) > 65535 or int(last) > 65535 or int(first) > int(last):
            return False
    return True


#: Порт профилей игрового фильтра при выключенном фильтре — на нём ничего не ходит.
GAME_FILTER_OFF_PORT = "12"


def load_settings(
    bundle: Path, ws_override: str = "", game_override: str = ""
) -> Settings:
    """Настройки из service.bat и его файлов в utils.

    Без переопределений — как у службы: режимы читаются из
    ``utils\\game_filter.enabled`` и ``utils\\youtube_ws.enabled``, если файлы
    есть. ``game_override`` — ``off`` или ``all``; ``ws_override`` — один из
    режимов Youtube WS.
    """
    if not (bundle / "service.bat").exists():
        raise ConvertError("service.bat: нет файла — это не папка сборки")
    service = read_text(bundle / "service.bat")
    name = "service.bat"

    # Игровой фильтр (:game_switch_status).
    default_tcp = _anchor(service, r'set "GameFilterTCPRange=([0-9,\-]+)"', name)
    default_udp = _anchor(service, r'set "GameFilterUDPRange=([0-9,\-]+)"', name)
    off_tcp = _anchor(service, r'set "GameFilterTCP=(\d+)"', name)
    off_udp = _anchor(service, r'set "GameFilterUDP=(\d+)"', name)
    mode, tcp_candidate, udp_candidate = "disabled", "", ""
    if game_override:
        if game_override not in ("off", "all"):
            raise ConvertError("--game-filter: off или all")
        mode = "disabled" if game_override == "off" else "all"
    else:
        flag = bundle / "utils" / "game_filter.enabled"
        if flag.exists():
            for raw in read_text(flag).splitlines():
                if not raw.strip() or raw.lstrip().startswith(";"):
                    continue
                key, separator, value = raw.strip().partition("=")
                key, value = key.strip().lower(), value.strip()
                if not separator:
                    if key in ("all", "tcp", "udp"):
                        mode = key
                    continue
                if key == "mode":
                    mode = value.lower()
                elif key in ("tcp", "udp"):
                    if value:
                        if key == "tcp":
                            tcp_candidate = value
                        else:
                            udp_candidate = value
                    else:
                        mode = key
    tcp_range = tcp_candidate if tcp_candidate and _valid_range(tcp_candidate) else default_tcp
    udp_range = udp_candidate if udp_candidate and _valid_range(udp_candidate) else default_udp
    if mode == "all":
        game_tcp, game_udp = tcp_range, udp_range
    elif mode == "tcp":
        game_tcp, game_udp = tcp_range, off_udp
    elif mode == "udp":
        game_tcp, game_udp = off_tcp, udp_range
    else:
        game_tcp, game_udp = off_tcp, off_udp

    # Режим Youtube WS (:youtube_ws_status).
    modes: dict[str, tuple[str, str]] = {}
    for match in re.finditer(
        r'call :youtube_ws_mode ([a-z0-9\-]+)(?: "([^"]*)")?(?: "([^"]*)")?', service
    ):
        modes[match.group(1)] = (match.group(2) or "", match.group(3) or "")
    ws_default = _anchor(
        service, r'if not exist "%YoutubeWSFile%" set "YoutubeWSRequestedMode=([a-z0-9\-]+)"', name
    )
    requested = ws_override or ws_default
    if not ws_override:
        flag = bundle / "utils" / "youtube_ws.enabled"
        if flag.exists():
            for raw in read_text(flag).splitlines():
                found = re.fullmatch(r"\s*mode=([a-z][a-z0-9\-]*)\s*", raw, re.IGNORECASE)
                if found:
                    requested = found.group(1).lower()
                    break
    if ws_override and requested not in modes:
        raise ConvertError(f"--youtube-ws: неизвестный режим «{ws_override}»")
    if requested not in modes:
        # Неизвестный режим — как в service.bat: выключен.
        requested = "disabled"
    if requested == "disabled":
        # Режим выключен: service.bat выходит, ничего не подставляя.
        return Settings(game_tcp, game_udp, "disabled")
    actions, extra = modes[requested]
    options = _set_value(service, "YoutubeWSOptions", name)
    if extra:
        options += " " + extra
    template = _set_value(service, "YoutubeWSProfile", name)
    profile = template.replace("%YoutubeWSActions%", actions).strip()
    return Settings(game_tcp, game_udp, requested, options.strip(), profile)


# --- Команда winws2 -----------------------------------------------------------


def command_of(text: str, name: str) -> str:
    """Хвост команды после ``winws2.exe"``: строки продолжения склеены,
    переменные ещё не подставлены."""
    lines = text.splitlines()
    for index, line in enumerate(lines):
        found = re.search(r'winws2\.exe"', line)
        if not found:
            continue
        parts = [line[found.end():].strip()]
        continuing = line.rstrip().endswith("^")
        while continuing:
            parts[-1] = parts[-1].rstrip()
            if parts[-1].endswith("^"):
                parts[-1] = parts[-1][:-1]
            index += 1
            if index >= len(lines):
                raise ConvertError(f"{name}: обрыв продолжения строки")
            # Пустые строки внутри команды, продолженной через «^», пропускаются.
            if not lines[index].strip():
                continue
            parts.append(lines[index].strip())
            continuing = lines[index].rstrip().endswith("^")
        return " ".join(part.strip() for part in parts if part.strip())
    raise ConvertError(f"{name}: нет команды winws2.exe")


def tokenize(command: str) -> list[str]:
    """Делит командную строку по пробелам вне кавычек; кавычки снимает."""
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
    if quoted:
        raise ConvertError("в команде не закрыта кавычка")
    if current:
        tokens.append("".join(current))
    return tokens


def expand(command: str, settings: Settings, root: str = "") -> str:
    """Подстановка переменных; ``root`` — папка сборки для ``%BIN%`` и других
    (без него пути записываются относительно папки сборки)."""
    base = root.rstrip("\\") + "\\" if root else ""
    variables = {
        "%GameFilterTCP%": settings.game_tcp,
        "%GameFilterUDP%": settings.game_udp,
        "%YoutubeWSOptions%": settings.ws_options,
        "%YoutubeWSProfile%": settings.ws_profile,
        "%BIN%": f"{base}bin\\",
        "%LISTS%": f"{base}lists\\",
        "%LUA%": f"{base}lua\\",
    }
    for variable, value in variables.items():
        command = command.replace(variable, value)
    # В bat «!» экранируется как «^!» при отложенном раскрытии.
    return command.replace("^!", "!")


# --- Модель команды -----------------------------------------------------------


@dataclass
class Action:
    """Одно ``--lua-desync`` с аргументами и фильтрами, действовавшими на него."""
    function: str
    args: list[tuple[str, str]]
    payload: str | None = None
    in_range: str | None = None
    out_range: str | None = None


@dataclass
class Profile:
    name: str | None = None
    template: str | None = None
    imports: list[str] = field(default_factory=list)
    # Параметры отбора в порядке команды: (имя, значение).
    options: list[tuple[str, str]] = field(default_factory=list)
    actions: list[Action] = field(default_factory=list)


@dataclass
class Command:
    # Что стоит до первого профиля: перехват, заготовки, Lua.
    global_options: list[tuple[str, str]]
    profiles: list[Profile]
    # Все параметры команды по группам ``--new`` — для сверки при записи.
    groups: list[list[tuple[str, str]]] = field(default_factory=list)


def _starts_profile(option: str) -> bool:
    return option in ("--template", "--name") or option.startswith("--filter-")


def groups_of(command: str, name: str = "") -> list[list[tuple[str, str]]]:
    """Команда — группы «параметр, значение», разделённые ``--new``."""
    groups: list[list[tuple[str, str]]] = [[]]
    for token in tokenize(command):
        if token == "--new":
            groups.append([])
            continue
        option, separator, value = token.partition("=")
        if not option.startswith("--"):
            raise ConvertError(f"{name}: не разобрать параметр «{token}»")
        groups[-1].append((option, value if separator else ""))
    return groups


def parse(command: str, name: str = "") -> Command:
    """Разбирает командную строку с подставленными переменными."""
    groups = groups_of(command, name)
    global_options: list[tuple[str, str]] = []
    profiles: list[Profile] = []
    for index, group in enumerate(groups):
        # Пустая группа — профиль, который ни во что раскрылся (Youtube WS выключен).
        if not group:
            if index == 0:
                raise ConvertError(f"{name}: пустая команда")
            continue
        if index == 0:
            # Первый профиль может стоять в одной группе с глобальными
            # параметрами: шаблон «i» идёт до первого --new.
            cut = next((i for i, (option, _) in enumerate(group) if _starts_profile(option)), len(group))
            global_options = group[:cut]
            group = group[cut:]
            if not group:
                continue
        profile = Profile()
        profiles.append(profile)
        # Внутрипрофильные фильтры действуют с момента указания до переопределения.
        payload = in_range = out_range = None
        for option, value in group:
            if option == "--template":
                profile.template = value
            elif option == "--import":
                profile.imports.append(value)
            elif option == "--name":
                profile.name = value
            elif option == "--payload":
                payload = value
            elif option == "--in-range":
                in_range = value
            elif option == "--out-range":
                out_range = value
            elif option == "--lua-desync":
                parts = value.split(":")
                args = [tuple(part.split("=", 1)) if "=" in part else (part, "") for part in parts[1:]]
                profile.actions.append(Action(parts[0], args, payload, in_range, out_range))
            elif _starts_profile(option) and profile.actions:
                raise ConvertError(f"{name}: {option} после воздействий профиля")
            else:
                profile.options.append((option, value))
    return Command(global_options, profiles, groups)


def collapse(command: str) -> str:
    """Один пробел между параметрами; внутри кавычек всё как было."""
    out, quoted = [], False
    index = 0
    while index < len(command):
        char = command[index]
        if char == '"':
            quoted = not quoted
            out.append(char)
        elif char.isspace() and not quoted:
            out.append(" ")
            while index + 1 < len(command) and command[index + 1].isspace():
                index += 1
        else:
            out.append(char)
        index += 1
    return "".join(out)


def load_command(
    bundle: Path, bat: str, ws_override: str = "", game_override: str = "", root: str = ""
) -> str:
    """Командная строка winws2 для bat-файла сборки — с подстановками."""
    settings = load_settings(bundle, ws_override, game_override)
    text = read_text(bundle / bat)
    return collapse(expand(command_of(text, bat), settings, root))


def show(command: Command) -> str:
    """Структура команды текстом — для проверки разбора."""
    out = ["глобальные параметры:"] + [f"  {option}={value}" for option, value in command.global_options]
    for profile in command.profiles:
        title = profile.name or f"шаблон «{profile.template}»"
        imports = f" (импортирует {', '.join(profile.imports)})" if profile.imports else ""
        out.append(f"профиль {title}{imports}:")
        out += [f"  {option}={value}" for option, value in profile.options]
        for action in profile.actions:
            args = ":".join(f"{key}={value}" if value else key for key, value in action.args)
            filters = ", ".join(
                f"{label}={value}" for label, value in (
                    ("payload", action.payload), ("in", action.in_range), ("out", action.out_range))
                if value is not None
            )
            out.append(f"  -> {action.function}:{args}" + (f"   [{filters}]" if filters else ""))
    return "\n".join(out)


# --- Запись файла стратегии -----------------------------------------------------


#: Виды нагрузки в том порядке, в каком их перечисляет движок.
PAYLOADS = (
    "tls_client_hello", "http_req", "quic_initial", "discord_ip_discovery", "stun",
    "wireguard", "dht", "unknown", "empty",
)
ALL_PAYLOADS = frozenset(PAYLOADS)
KNOWN_PAYLOADS = ALL_PAYLOADS - {"unknown", "empty"}

#: Функции с аргументом `payload`; без него берут известные виды, остальные — все.
FUNCTIONS_WITH_PAYLOAD = {"fake", "multisplit", "multidisorder", "fakedsplit", "hostfakesplit", "udplen"}

#: Имена воздействий в файле стратегии — как в zapret2, через дефис.
ACTION_NAMES = {
    "fake": "fake",
    "multisplit": "multisplit",
    "multidisorder": "multidisorder",
    "fakedsplit": "fakedsplit",
    "hostfakesplit": "hostfakesplit",
    "syndata": "syndata",
    "send": "send",
    "udplen": "udplen",
    "quic_upgrade": "quic-upgrade",
    "wssize": "wssize",
    "wssize_compensate": "wssize-compensate",
    "wssize_first_retry": "wssize-first-retry",
}

#: Скрипты, которые движок заменяет своими воздействиями и чтением заготовок.
LUA_SCRIPTS = {
    "blobs.lua", "zapret-lib.lua", "zapret-antidpi.lua",
    "wssize-compensate.lua", "wssize-retry.lua", "quic-upgrade.lua",
}

#: Заготовки внутри winws2.exe: в файле стратегии — встроенные фейки движка.
BUILTIN_BLOBS = {"fake_default_tls": "!", "fake_default_http": "!http"}

#: Параметры отбора профиля и их ключи в файле стратегии.
LIST_OPTIONS = {
    "--hostlist": "hostlist",
    "--hostlist-exclude": "hostlist-exclude",
    "--hostlist-domains": "hostlist-domains",
    "--hostlist-exclude-domains": "hostlist-exclude-domains",
    "--ipset": "ipset",
    "--ipset-exclude": "ipset-exclude",
}
SELECT_OPTIONS = set(LIST_OPTIONS) | {"--filter-tcp", "--filter-udp", "--filter-l7"}

#: Протоколы прикладного уровня, по которым узнаётся транспорт профиля без
#: явного ``--filter-tcp``/``--filter-udp``.
L7_UDP = {"quic", "discord", "stun"}
L7_TCP = {"http", "tls"}

#: Профиль, который ведёт автолист движка, — общий хостлист на 80 и 443.
AUTOLIST_PROFILE = "Domain TLS"

SERVICE_STRATEGY = "zapret-discord-youtube-2.0.0"
SERVICE_BAT = "general.bat"
SERVICE_WS = "ws-disorder"
SERVICE_GAME = "off"
REPOSITORY = "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/main"


def payload_set(text: str, where: str) -> frozenset:
    kinds = set()
    for name in text.split(","):
        name = name.strip()
        if name == "all":
            kinds |= ALL_PAYLOADS
        elif name == "known":
            kinds |= KNOWN_PAYLOADS
        elif name in PAYLOADS:
            kinds.add(name)
        else:
            raise ConvertError(f"{where}: неизвестный вид нагрузки «{name}»")
    return frozenset(kinds)


def payload_text(kinds: frozenset) -> str:
    if kinds == ALL_PAYLOADS:
        return "all"
    if kinds == KNOWN_PAYLOADS:
        return "known"
    return ",".join(name for name in PAYLOADS if name in kinds)


def quote(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def array(items) -> str:
    return "[" + ", ".join(quote(str(item)) for item in items) + "]"


def ports_array(text: str, where: str) -> str:
    """Список портов: числа — числами, диапазоны — строками."""
    items = []
    for item in text.split(","):
        item = item.strip()
        if re.fullmatch(r"\d+", item):
            items.append(str(int(item)))
        elif re.fullmatch(r"\d+-\d+", item):
            items.append(quote(item))
        else:
            raise ConvertError(f"{where}: не разобрать порты «{text}»")
    return "[" + ", ".join(items) + "]"


def list_name(value: str, where: str) -> str:
    """Лист — имя файла в папке листов движка."""
    name = value.replace("\\", "/")
    if name.lower().startswith("lists/"):
        name = name[len("lists/"):]
    if not name or name.endswith("/"):
        raise ConvertError(f"{where}: не разобрать имя листа «{value}»")
    return name


def hex_blob(spec: str, where: str) -> str:
    digits = spec[2:] if spec[:2].lower() == "0x" else ""
    if not digits or len(digits) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", digits):
        raise ConvertError(f"{where}: не разобрать заготовку «{spec}» — нужно 0x и чётное число hex-цифр")
    return "0x" + digits.lower()


def blob_expression(expression: str, where: str) -> str:
    """Определение заготовки в ``--lua-init=имя=выражение`` — только нули."""
    found = re.fullmatch(r"\s*string\.rep\(\s*string\.char\(0\)\s*,\s*(\d+)\s*\)\s*", expression)
    if not found:
        raise ConvertError(f"{where}: выражение заготовки «{expression}» не переносится")
    return "0x" + "00" * int(found.group(1))


def covered(port_range: str, capture: str) -> bool:
    """Диапазон портов целиком лежит в перехватываемых диапазонах."""
    first, _, last = port_range.partition("-")
    low, high = int(first), int(last or first)
    for item in capture.split(","):
        item = item.strip()
        if not item:
            continue
        start, _, end = item.partition("-")
        start, end = int(start), int(end or start)
        if start <= low and high <= end:
            return True
    return False


def load_blobs(lua: Path) -> dict[str, str]:
    """Заготовки из blobs.lua: имя — файл в папке bin сборки."""
    if not lua.exists():
        raise ConvertError(f"{lua}: нет файла — это не папка сборки")
    blobs = {}
    for match in re.finditer(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]+)"', read_text(lua), re.MULTILINE):
        blobs[match.group(1)] = "bin/" + match.group(2)
    if not blobs:
        raise ConvertError(f"{lua.name}: не найти заготовок — файл изменился")
    return blobs


def slug(title: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")


class Renderer:
    """Собирает текст файла стратегии из модели команды и сверяет, что каждый
    параметр команды нашёл своё место в файле."""

    def __init__(
        self, command: Command, blobs: dict[str, str], heading: list[str], name: str, bundle: Path
    ):
        self.command = command
        self.blobs = blobs
        self.heading = heading
        self.name = name
        self.bundle = bundle
        self.left: Counter = Counter()
        for group in command.groups:
            self.left.update(group)
        self.lifetime: int | None = None
        self.autolist = False
        # Перехват оригинала (--wf-*-out) и порты профилей — для сверки.
        self.capture: dict[str, list[str]] = {"tcp": [], "udp": []}
        self.profile_ports: dict[str, list[str]] = {"tcp": [], "udp": []}
        self.templates = {
            profile.template: profile for profile in command.profiles if profile.template is not None
        }

    def take(self, option: str, value: str) -> None:
        key = (option, value)
        if self.left[key] <= 0:
            raise ConvertError(f"{self.name}: параметр {option}={value} учтён, но его нет в команде")
        self.left[key] -= 1

    def blob(self, name: str, where: str) -> str:
        spec = self.blobs.get(name)
        if spec is None:
            raise ConvertError(f"{where}: заготовка «{name}» не определена")
        if spec.startswith("bin/") and not (self.bundle / spec).exists():
            raise ConvertError(f"{where}: нет файла {spec} в папке сборки")
        return spec

    def render(self) -> str:
        self.render_globals()
        out: list[str] = []
        used_templates: set[str] = set()
        for profile in self.command.profiles:
            if profile.template is not None:
                # Шаблон: его параметры уходут в импортирующие профили.
                if profile.actions or any(option.startswith("--filter-") for option, _ in profile.options):
                    raise ConvertError(f"{self.name}: шаблон «{profile.template}» с отбором или воздействиями")
                self.take("--template", profile.template)
                for name in profile.imports:
                    self.take("--import", name)
                for option, value in profile.options:
                    self.take(option, value)
                continue
            used_templates.update(item.template for item in self.template_chain(profile))
            if out:
                out.append("")
            out += self.render_profile(profile)
        unused = set(self.templates) - used_templates
        if unused:
            raise ConvertError(f"{self.name}: шаблон «{sorted(unused)[0]}» никуда не импортируется")
        self.check_capture()

        head = list(self.heading) + [f"name = {quote(self.name)}"]
        if self.lifetime is not None:
            head += [
                "",
                "# Youtube WS: сколько секунд живёт запись «адрес → имя» (ipcache-lifetime zapret2).",
                f"ipcache-lifetime = {self.lifetime}",
            ]
        out = head + ["", "[files]", 'base = ".."', ""] + out
        if self.autolist:
            out += [
                "",
                "# Детектор: три неудачи подряд, каждая не позже чем через 60 с после предыдущей,",
                "# — и имя хоста попадает в автолист (файл в папке листов).",
                "[detector]",
                "fail-threshold = 3",
                "fail-window = 60",
                "retrans-threshold = 3",
                'autolist = "list-auto.txt"',
            ]
        out += [
            "",
            "[update]",
            f'base-url = "{REPOSITORY}"',
            '"ipset-all.txt" = ".service/ipset-service.txt"',
            '"ipset-exclude.txt" = "lists/ipset-exclude.txt"',
            '"list-exclude.txt" = "lists/list-exclude.txt"',
            '"list-general.txt" = "lists/list-general.txt"',
            '"list-google.txt" = "lists/list-google.txt"',
        ]
        leftover = [f"{option}={value}" for (option, value), count in sorted(self.left.items()) if count > 0]
        if leftover:
            raise ConvertError(f"{self.name}: параметры не попали в файл: {', '.join(leftover)}")
        return "\n".join(out) + "\n"

    # --- Глобальные параметры -------------------------------------------------

    def render_globals(self) -> None:
        for option, value in self.command.global_options:
            where = self.name
            if option in ("--wf-tcp-out", "--wf-udp-out"):
                # Проверяются после профилей: перехват должен покрывать их порты.
                self.capture["tcp" if option == "--wf-tcp-out" else "udp"].append(value)
                self.take(option, value)
            elif option in ("--wf-tcp-empty", "--ipcache-hostname"):
                if value != "1":
                    raise ConvertError(f"{where}: {option}={value} — переносится только «=1»")
                self.take(option, value)
            elif option == "--ipcache-lifetime":
                if not value.isdigit() or int(value) <= 0:
                    raise ConvertError(f"{where}: --ipcache-lifetime={value} — целое положительное число")
                self.lifetime = int(value)
                self.take(option, value)
            elif option == "--blob":
                name, separator, spec = value.partition(":")
                if not separator or not name:
                    raise ConvertError(f"{where}: --blob={value} — нужно «имя:0x…»")
                self.blobs[name] = hex_blob(spec, where)
                self.take(option, value)
            elif option == "--lua-init":
                if value.startswith("@"):
                    script = value.replace("\\", "/").rsplit("/", 1)[-1].lower()
                    if script not in LUA_SCRIPTS:
                        raise ConvertError(f"{where}: Lua-скрипт «{value}» не переносится")
                else:
                    name, separator, expression = value.partition("=")
                    if not separator or not name:
                        raise ConvertError(f"{where}: --lua-init={value} — не разобрать")
                    self.blobs[name] = blob_expression(expression, where)
                self.take(option, value)
            else:
                raise ConvertError(f"{where}: глобальный параметр «{option}» не переносится")

    def check_capture(self) -> None:
        """Перехват оригинала покрывает порты всех профилей: тогда портов
        профилей хватает и движку."""
        for proto in ("tcp", "udp"):
            capture = ",".join(self.capture[proto])
            for port_range in self.profile_ports[proto]:
                if port_range != GAME_FILTER_OFF_PORT and not covered(port_range, capture):
                    raise ConvertError(
                        f"{self.name}: профиль на порту {port_range} вне перехвата --wf-{proto}-out={capture}"
                    )

    # --- Профили --------------------------------------------------------------

    def template_chain(self, profile: Profile) -> list[Profile]:
        """Шаблоны, параметры которых наследует профиль, — от самого общего к
        ближайшему (шаблон сам может импортировать другой шаблон)."""
        chain: list[Profile] = []
        for name in profile.imports:
            template = self.templates.get(name)
            if template is None:
                raise ConvertError(
                    f"{self.name}: профиль «{profile.name}» импортирует «{name}», а такого шаблона нет"
                )
            chain += self.template_chain(template) + [template]
        return chain

    def inherited(self, profile: Profile) -> list[tuple[str, str]]:
        """Параметры отбора профиля вместе с унаследованными из шаблонов."""
        options: list[tuple[str, str]] = []
        for template in self.template_chain(profile):
            options += template.options
        return options + profile.options

    def render_profile(self, profile: Profile) -> list[str]:
        where = f"{self.name}: профиль «{profile.name}»"
        if profile.name is None:
            raise ConvertError(f"{self.name}: у профиля нет --name")
        self.take("--name", profile.name)
        if not profile.actions:
            raise ConvertError(f"{where}: нет воздействий")
        for name in profile.imports:
            self.take("--import", name)
        for option, value in profile.options:
            self.take(option, value)
        options = self.inherited(profile)
        found: dict[str, list[str]] = {}
        for option, value in options:
            if option not in SELECT_OPTIONS:
                raise ConvertError(f"{where}: параметр отбора «{option}» не переносится")
            found.setdefault(option, []).append(value)

        tcp = found.get("--filter-tcp", [])
        udp = found.get("--filter-udp", [])
        if len(tcp) > 1 or len(udp) > 1 or (tcp and udp):
            raise ConvertError(f"{where}: профиль с двумя фильтрами портов не переносится")
        l7 = ",".join(found.get("--filter-l7", [])).split(",")
        l7 = [item.strip() for item in l7 if item.strip()]
        unknown = [item for item in l7 if item not in L7_UDP | L7_TCP | {"unknown"}]
        if unknown:
            raise ConvertError(f"{where}: протокол «{unknown[0]}» не переносится")
        if tcp:
            proto, ports = "tcp", tcp[0]
        elif udp:
            proto, ports = "udp", udp[0]
        elif set(l7) <= L7_UDP and l7:
            proto, ports = "udp", ""
        elif set(l7) <= L7_TCP and l7:
            proto, ports = "tcp", ""
        else:
            raise ConvertError(f"{where}: не понять транспорт — нет --filter-tcp/--filter-udp")
        port_ranges = [item.strip() for item in ports.split(",") if item.strip()]
        self.profile_ports[proto].extend(port_ranges)
        for port_range in port_ranges:
            ports_array(port_range, where)

        out: list[str] = []
        if GAME_FILTER_OFF_PORT in port_ranges:
            out.append("# Игровой фильтр выключен (как в service.bat по умолчанию): профиль")
            out.append("# стоит на порту 12 и не действует. Включить — заменить порты на 1024-65535.")
        out += ["[[profile]]", f"name = {quote(profile.name)}", f'proto = "{proto}"']
        if port_ranges:
            out.append("ports = " + ports_array(ports, where))
        if l7:
            out.append("l7 = " + array(l7))
        for option, key in LIST_OPTIONS.items():
            if option in found:
                names: list[str] = []
                for value in found[option]:
                    names += [list_name(item, where) for item in value.split(",")]
                out.append(f"{key} = " + array(names))
        if profile.name == AUTOLIST_PROFILE:
            out += [
                "# Профиль ведёт автолист: хосты из list-auto.txt обрабатываются как записанные в хостлисте.",
                "autolist = true",
            ]
            self.autolist = True
        state: dict[str, str | None] = {}
        for action in profile.actions:
            out += [""] + self.render_action(action, state, where)
        return out

    # --- Воздействия ----------------------------------------------------------

    def render_action(self, action: Action, state: dict[str, str | None], where: str) -> list[str]:
        kind = ACTION_NAMES.get(action.function)
        if kind is None:
            raise ConvertError(f"{where}: воздействие «{action.function}» не переносится")
        at = f"{where}: {action.function}"
        args = dict(action.args)
        if len(args) != len(action.args):
            raise ConvertError(f"{at}: аргумент повторяется")
        written = ":".join([action.function] + [f"{key}={value}" if value else key for key, value in action.args])
        self.take("--lua-desync", written)
        # Фильтры профиля действуют на все воздействия, шедшие после них.
        for key, option in (("payload", "--payload"), ("in_range", "--in-range"), ("out_range", "--out-range")):
            value = getattr(action, key)
            if value != state.get(key):
                if value is not None:
                    self.take(option, value)
                state[key] = value

        lines = ['[[profile.desync]]', f"action = {quote(kind)}"]
        if action.function in ("fake", "syndata"):
            blob_key = "blob" if action.function == "fake" else "fake-syndata"
            if "blob" in args:
                lines.append(f"{blob_key} = {quote(self.blob(args.pop('blob'), at))}")
            elif action.function == "fake":
                raise ConvertError(f"{at}: нет аргумента blob")
            if "tls_mod" in args:
                lines.append("tls-mod = " + array(args.pop("tls_mod").split(",")))
        if action.function in ("multisplit", "multidisorder", "fakedsplit"):
            if "pos" in args:
                lines.append("split-pos = " + array(args.pop("pos").split(",")))
            if "seqovl" in args:
                overlap = args.pop("seqovl")
                if not overlap.isdigit():
                    raise ConvertError(
                        f"{at}: seqovl={overlap} — движок поддерживает только число байт"
                    )
                lines.append(f"seqovl = {overlap}")
            if "seqovl_pattern" in args:
                lines.append(f"seqovl-pattern = {quote(self.blob(args.pop('seqovl_pattern'), at))}")
            if "pattern" in args:
                lines.append(f"fakedsplit-pattern = {quote(self.blob(args.pop('pattern'), at))}")
            nofake = []
            for name in sorted(args, key=str):
                if re.fullmatch(r"nofake[1-4]", name):
                    if args.pop(name):
                        raise ConvertError(f"{at}: {name} — флаг без значения")
                    nofake.append(int(name[6:]))
            if nofake:
                lines.append("nofake = [" + ", ".join(map(str, nofake)) + "]")
        if action.function == "hostfakesplit":
            if "host" in args:
                lines.append(f"hostfakesplit-host = {quote(args.pop('host'))}")
            if "midhost" in args:
                lines.append(f"midhost = {quote(args.pop('midhost'))}")
        if action.function == "udplen":
            for name in ("increment", "min", "max"):
                if name in args:
                    value = args.pop(name)
                    if not re.fullmatch(r"-?\d+", value):
                        raise ConvertError(f"{at}: {name}={value} — не число")
                    lines.append(f"{name} = {value}")
            if "pattern" in args:
                lines.append(f"pattern = {quote(self.blob(args.pop('pattern'), at))}")
        if action.function == "wssize":
            for name in ("wsize", "scale"):
                if name in args:
                    value = args.pop(name)
                    if not value.isdigit():
                        raise ConvertError(f"{at}: {name}={value} — не число")
                    lines.append(f"{name} = {value}")

        if "repeats" in args:
            value = args.pop("repeats")
            if not value.isdigit():
                raise ConvertError(f"{at}: repeats={value} — не число")
            lines.append(f"repeats = {value}")
        for name, key in (("tcp_ts", "tcp-ts"), ("tcp_seq", "tcp-seq"), ("tcp_ack", "tcp-ack")):
            if name in args:
                value = args.pop(name)
                if not re.fullmatch(r"-?\d+", value):
                    raise ConvertError(f"{at}: {name}={value} — не число")
                lines.append(f"{key} = {value}")
        for name, key in (("tcp_ts_up", "tcp-ts-up"), ("tcp_md5", "tcp-md5")):
            if name in args:
                if args.pop(name):
                    raise ConvertError(f"{at}: {name} — флаг без значения")
                lines.append(f"{key} = true")
        if "ip_id" in args:
            value = args.pop("ip_id")
            if value not in ("seq", "zero", "rnd", "none"):
                raise ConvertError(f"{at}: ip_id={value} — неизвестный режим")
            lines.append(f"ip-id = {quote(value)}")
        if "dir" in args:
            value = args.pop("dir")
            if value != "out":
                raise ConvertError(f"{at}: dir={value} — движок воздействует только на исходящие (dir=out)")
        own = payload_set(args.pop("payload"), at) if "payload" in args else None
        # У воздействия два фильтра видов нагрузки. Фильтр экземпляра — текущий
        # `--payload` профиля, пересечённый с собственным `payload` функции. И
        # внутренняя проверка самой функции: её `payload_check` читает только
        # свой аргумент, а без него берёт «известные» (в разборе оригинала в
        # скобках — одни собственные аргументы: `fake(payload="all", …)`).
        # Функции без такого аргумента — `send`, `quic_upgrade` — внутренней
        # проверки не делают. Действует пересечение обоих фильтров; поэтому в
        # команде сборки после `--payload=unknown` пишут явный `payload=all`.
        default = KNOWN_PAYLOADS if action.function in FUNCTIONS_WITH_PAYLOAD else ALL_PAYLOADS
        kinds = payload_set(action.payload, at) if action.payload is not None else ALL_PAYLOADS
        kinds &= own if own is not None else default
        # Пересечение пусто — воздействие в оригинале не действует ни на один пакет.
        if not kinds:
            lines.append("payload = []")
        elif kinds != default:
            lines.append(f"payload = {quote(payload_text(kinds))}")
        for value, key, plain in ((action.out_range, "out-range", "a"), (action.in_range, "in-range", "x")):
            if value is not None and not re.fullmatch(r"-(?:n|d|s)\d+|a|x", value):
                raise ConvertError(f"{at}: предел «{value}» не переносится")
            if value is not None and value != plain:
                lines.append(f"{key} = {quote(value)}")
        if args:
            name = sorted(args)[0]
            raise ConvertError(f"{at}: аргумент «{name}» не переносится")
        return lines


def strategy_text(
    bundle: Path,
    bat: str,
    name: str,
    ws_mode: str,
    game_mode: str,
    file_blobs: dict[str, str],
    heading: list[str],
) -> str:
    command = load_command(bundle, bat, ws_mode, game_mode)
    blobs = dict(file_blobs)
    blobs.update(BUILTIN_BLOBS)
    renderer = Renderer(parse(command, bat), blobs, heading, name, bundle)
    return renderer.render()


def write_file(path: Path, text: str) -> None:
    if path.exists() and path.read_bytes() == text.encode("utf-8"):
        return
    path.write_bytes(text.encode("utf-8"))


def write_all(bundle: Path, out: Path, ws_mode: str, game_mode: str) -> int:
    """Файлы стратегий для всех bat сборки и файл службы — в папку ``out``."""
    file_blobs = load_blobs(bundle / "lua" / "blobs.lua")
    scripts = sorted(
        (path for path in bundle.glob("*.bat") if path.name.lower() != "service.bat"),
        key=lambda path: slug(path.stem),
    )
    if not scripts:
        raise ConvertError(f"{bundle}: нет bat-файлов стратегий")
    out.mkdir(parents=True, exist_ok=True)
    game_note = (
        "игровой фильтр выключен (профили GameFilter стоят на порту 12 и не действуют)"
        if game_mode == "off"
        else f"игровой фильтр включён (профили GameFilter — порты {_game_range(bundle, game_mode)})"
    )
    written = []
    for script in scripts:
        title = script.stem
        heading = [
            f"# Стратегия «{title}» сборки zapret-discord-youtube 2.0.0 — перенесена из {script.name}",
            "# tools/bundle2toml.py (ядро zapret2). Профили — в порядке команды winws2.exe.",
            f"# Youtube WS — режим «{ws_mode}», {game_note}.",
        ]
        text = strategy_text(bundle, script.name, slug(title), ws_mode, game_mode, file_blobs, heading)
        target = out / (slug(title) + ".toml")
        write_file(target, text)
        written.append(target.name)
    heading = [
        f"# Стратегия «zapret-discord-youtube 2.0.0» — служба сборки запрета с настройками",
        f"# по умолчанию: команда {SERVICE_BAT}, Youtube WS в режиме «{SERVICE_WS}»,",
        "# игровой фильтр выключен. tools/bundle2toml.py (ядро zapret2).",
    ]
    text = strategy_text(
        bundle, SERVICE_BAT, SERVICE_STRATEGY, SERVICE_WS, SERVICE_GAME, file_blobs, heading
    )
    write_file(out / f"{SERVICE_STRATEGY}.toml", text)
    written.append(f"{SERVICE_STRATEGY}.toml")
    print(f"записано файлов: {len(written)}")
    for name in written:
        print(f"  {name}")
    return 0


def _game_range(bundle: Path, game_mode: str) -> str:
    settings = load_settings(bundle, SERVICE_WS, game_mode)
    return settings.game_tcp


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Команда winws2 стратегии сборки 2.0.0")
    parser.add_argument("--bundle", required=True, type=Path, help="папка сборки с general*.bat")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--command", metavar="BAT", help="готовая командная строка оригинала")
    mode.add_argument("--profiles", metavar="BAT", help="структура команды для проверки")
    mode.add_argument("--out", metavar="DIR", type=Path, help="записать файлы стратегий (TOML) для всех bat сборки")
    parser.add_argument("--root", default="", help="папка сборки для %%BIN%%, %%LISTS%%, %%LUA%%")
    parser.add_argument("--youtube-ws", default="", help="режим Youtube WS вместо файла в utils")
    parser.add_argument("--game-filter", default="", choices=("", "off", "all"), help="игровой фильтр вместо файла в utils")
    args = parser.parse_args(argv)
    try:
        if args.out:
            # Настройки службы по умолчанию, без файлов в utils: так файлы не зависят
            # от того, что настроено в рабочей копии сборки.
            return write_all(
                args.bundle, args.out, args.youtube_ws or SERVICE_WS, args.game_filter or SERVICE_GAME
            )
        command = load_command(args.bundle, args.command or args.profiles, args.youtube_ws, args.game_filter, args.root)
        if args.command:
            print(command)
        else:
            print(show(parse(command, args.profiles)))
    except ConvertError as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
