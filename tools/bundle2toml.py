#!/usr/bin/env python3
"""Стратегии сборки zapret-discord-youtube 2.0.0 (bat, ядро zapret2) — в файлы
стратегий движка (TOML).

    python -I tools/bundle2toml.py --bundle <папка сборки> --command "general.bat" [--root C:\\zapret2]
    python -I tools/bundle2toml.py --bundle <папка сборки> --profiles "general.bat"

Сборка хранит каждую стратегию как bat-файл с одной командой ``winws2.exe``:
профили разделены ``--new``, воздействия — ``--lua-desync=функция:аргумент=…``.
Переменные ``%BIN%``, ``%LISTS%``, ``%LUA%``, ``%GameFilterTCP%``,
``%GameFilterUDP%``, ``%YoutubeWSOptions%``, ``%YoutubeWSProfile%`` подставляет
``service.bat`` — здесь те же подстановки по тем же правилам. ``--command``
выдаёт готовую командную строку оригинала: ею запускают ``winws2.exe`` на
стенде, чтобы снять эталон.

Неизвестный параметр — ошибка: новая версия сборки не должна терять параметры
молча. Только стандартная библиотека.
"""

import argparse
import re
import sys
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
    service.bat начинает раздел с обнуления."""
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


def load_settings(bundle: Path, ws_override: str = "") -> Settings:
    """Настройки из service.bat и его файлов в utils."""
    if not (bundle / "service.bat").exists():
        raise ConvertError("service.bat: нет файла — это не папка сборки")
    service = read_text(bundle / "service.bat")
    name = "service.bat"

    # Игровой фильтр (:game_switch_status).
    default_range = _anchor(service, r'set "GameFilterTCPRange=([0-9,\-]+)"', name)
    off_tcp = _anchor(service, r'set "GameFilterTCP=(\d+)"', name)
    off_udp = _anchor(service, r'set "GameFilterUDP=(\d+)"', name)
    mode, tcp_candidate, udp_candidate = "disabled", "", ""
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
    tcp_range = tcp_candidate if tcp_candidate and _valid_range(tcp_candidate) else default_range
    udp_range = udp_candidate if udp_candidate and _valid_range(udp_candidate) else default_range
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


def _starts_profile(option: str) -> bool:
    return option in ("--template", "--name") or option.startswith("--filter-")


def parse(command: str, name: str = "") -> Command:
    """Разбирает командную строку с подставленными переменными."""
    tokens = tokenize(command)
    groups: list[list[tuple[str, str]]] = [[]]
    for token in tokens:
        if token == "--new":
            groups.append([])
            continue
        option, separator, value = token.partition("=")
        if not option.startswith("--"):
            raise ConvertError(f"{name}: не разобрать параметр «{token}»")
        groups[-1].append((option, value if separator else ""))

    global_options: list[tuple[str, str]] = []
    profiles: list[Profile] = []
    for index, group in enumerate(groups):
        if index == 0:
            # Первый профиль может стоять в одной группе с глобальными
            # параметрами: шаблон «i» идёт до первого --new.
            cut = next((i for i, (option, _) in enumerate(group) if _starts_profile(option)), len(group))
            global_options = group[:cut]
            group = group[cut:]
            if not group:
                continue
        elif not group:
            raise ConvertError(f"{name}: пустой профиль")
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
    return Command(global_options, profiles)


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


def load_command(bundle: Path, bat: str, ws_override: str = "", root: str = "") -> str:
    """Командная строка winws2 для bat-файла сборки — с подстановками."""
    settings = load_settings(bundle, ws_override)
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


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Команда winws2 стратегии сборки 2.0.0")
    parser.add_argument("--bundle", required=True, type=Path, help="папка сборки с general*.bat")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--command", metavar="BAT", help="готовая командная строка оригинала")
    mode.add_argument("--profiles", metavar="BAT", help="структура команды для проверки")
    parser.add_argument("--root", default="", help="папка сборки для %%BIN%%, %%LISTS%%, %%LUA%%")
    parser.add_argument("--youtube-ws", default="", help="режим Youtube WS вместо файла в utils")
    args = parser.parse_args(argv)
    try:
        command = load_command(args.bundle, args.command or args.profiles, args.youtube_ws, args.root)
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
